//! Operations on volumes of each layout.

use fsmnt_testkit::{Cursor, checked_locks};

use super::check::check;
use super::crash::{Recorder, put, torn};
use super::format::{EXT2, EXT3, EXT4, LARGE_BLOCKS, LAYOUTS, Layout, NO_JOURNAL};
use super::model::{Model, Random, Runner, pattern, time};
use crate::checksum::compute_superblock_csum;
use crate::io::Write as _;
use crate::{Ext, ExtCreate, ExtError, ExtWriter, Result};
use fsmnt_parser_core::bytes::le_u32;

type Volume = (ExtWriter, Cursor<Vec<u8>>);

/// Each part of an operation goes to the disk at once.
fn commit_each_change(volume: &ExtWriter) {
    let mut metadata = volume.metadata.lock();
    (metadata.cut_blocks, metadata.most_blocks) = (16, 0);
}

const NOW: crate::ExtTimestamp = time(1_700_000_000);
const MODE: ExtCreate = ExtCreate {
    mode: 0o644,
    uid: 1000,
    gid: 100,
    accessed: None,
    modified: None,
    created: None,
};

fn open(layout: Layout) -> Volume {
    let mut fs = Cursor::new(layout.format());
    let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
    (volume, fs)
}

fn close((mut volume, mut fs): Volume) -> Vec<u8> {
    volume.finish(&mut fs, NOW).unwrap();
    let image = fs.into_inner();
    check(&image);
    image
}

#[test]
fn an_empty_volume_is_consistent() {
    for layout in LAYOUTS {
        check(&layout.format());
        // Without a change, the writer leaves no trace.
        assert!(close(open(layout)) == layout.format(), "{layout:?}");
    }
}

#[test]
fn random_operations_agree_with_a_model() {
    for (seed, layout) in (1..).zip(LAYOUTS) {
        let (volume, mut fs) = open(layout);
        let model = Model::of(volume.ext(), &mut fs).unwrap();
        let mut runner = Runner::new(model, seed);
        runner.crowd(&volume, &mut fs, 90).unwrap();
        for _ in 0..250 {
            runner.step(&volume, &mut fs).unwrap();
        }
        volume.sync(&mut fs).unwrap();
        runner.compare(volume.ext(), &mut fs);
        runner.close_files();
        let image = close((volume, fs));
        let mut fs = Cursor::new(image);
        let ext = Ext::new(&mut fs).unwrap();
        runner.compare(&ext, &mut fs);
    }
}

#[test]
fn a_stop_at_any_write_leaves_the_state_before_or_after() {
    for (seed, layout) in (3..).zip([EXT3, EXT4, LARGE_BLOCKS]) {
        let mut fs = Recorder::new(layout.format());
        let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
        // A removal needs more than one transaction.
        commit_each_change(&volume);
        let model = Model::of(volume.ext(), &mut fs).unwrap();
        let mut runner = Runner::new(model, seed);
        runner.largest_file = 60_000;
        for _ in 0..12 {
            runner.step(&volume, &mut fs).unwrap();
        }
        volume.sync(&mut fs).unwrap();
        for step in 0..14 {
            let before = runner.model.clone();
            let mut image = fs.inner.get_ref().clone();
            fs.writes.clear();
            runner.step(&volume, &mut fs).unwrap();
            volume.sync(&mut fs).unwrap();
            for cut in 0..=fs.writes.len() {
                if let Some(write) = cut.checked_sub(1).map(|last| &fs.writes[last]) {
                    put(&mut image, write);
                }
                let mut fs = Cursor::new(image.clone());
                let mut volume = ExtWriter::recover(&mut fs, checked_locks(), NOW).unwrap();
                volume.finish(&mut fs, NOW).unwrap();
                let found = Model::of(volume.ext(), &mut fs).unwrap();
                if let Some(difference) = torn(&before, &runner.model, &found) {
                    panic!("step {step}, write {cut}: {difference}");
                }
                check(&fs.into_inner());
            }
        }
    }
}

#[test]
fn a_failed_write_stops_the_writer() {
    let prepare = || {
        let mut fs = Recorder::new(EXT4.format());
        let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
        volume.create_file(&mut fs, "old", &MODE, NOW).unwrap();
        volume.sync(&mut fs).unwrap();
        fs.writes.clear();
        (volume, fs)
    };
    let run = |volume: &ExtWriter, fs: &mut Recorder| -> Result<()> {
        volume.rename(fs, "old", "new", false, NOW)?;
        volume.sync(fs)
    };
    let (volume, mut fs) = prepare();
    run(&volume, &mut fs).unwrap();
    for fail_at in 0..fs.writes.len() {
        let (volume, mut fs) = prepare();
        fs.fail_at = Some(fail_at);
        assert!(matches!(run(&volume, &mut fs), Err(ExtError::Io(_))));
        fs.fail_at = None;
        let again = run(&volume, &mut fs);
        assert!(matches!(again, Err(ExtError::WriterStopped)), "{again:?}");
        assert!(matches!(
            volume.flush(&mut fs),
            Err(ExtError::WriterStopped)
        ));

        let mut volume = ExtWriter::recover(&mut fs, checked_locks(), NOW).unwrap();
        let names = ["old", "new"].map(|name| volume.open(&mut fs, name).is_ok());
        assert_ne!(names[0], names[1]);
        volume.finish(&mut fs, NOW).unwrap();
        check(fs.inner.get_ref());
    }
}

#[test]
fn a_volume_without_a_journal_only_leaks_space() {
    // A name leads to a complete file after each write, also if the device lost some of the
    // writes after its last flush.
    for layout in [EXT2, NO_JOURNAL] {
        let mut fs = Recorder::new(layout.format());
        let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
        let old = volume.create_file(&mut fs, "old", &MODE, NOW).unwrap();
        volume
            .write(&mut fs, &old, 0, &pattern(1, 20_000), NOW)
            .unwrap();
        let mut image = fs.inner.get_ref().clone();
        fs.flush().unwrap();
        fs.writes.clear();
        fs.flushes.clear();
        volume.rename(&mut fs, "old", "new", false, NOW).unwrap();
        let new = volume.create_file(&mut fs, "other", &MODE, NOW).unwrap();
        volume
            .write(&mut fs, &new, 0, &pattern(2, 9000), NOW)
            .unwrap();
        volume.set_size(&mut fs, &old, 9000, NOW).unwrap();
        volume.remove_file(&mut fs, "other", NOW).unwrap();
        let mut random = Random::new(1);
        let mut safe = 0;
        for end in 1..=fs.writes.len() {
            while fs.flushes.contains(&(end - 1)) && safe < end - 1 {
                put(&mut image, &fs.writes[safe]);
                safe += 1;
            }
            for attempt in 0..6 {
                let mut image = image.clone();
                for write in &fs.writes[safe..end] {
                    if attempt == 0 || random.below(2) == 0 {
                        put(&mut image, write);
                    }
                }
                let mut fs = Cursor::new(image);
                let ext = Ext::new(&mut fs).unwrap();
                let mut found = 0;
                for name in ["old", "new", "other"] {
                    let Ok(entry) = ext.root_directory().lookup(&mut fs, name.as_bytes()) else {
                        continue;
                    };
                    found += usize::from(name != "other");
                    let inode = ext.inode(&mut fs, entry.inode_number).unwrap();
                    assert!(inode.is_in_use());
                    let size = usize::try_from(inode.size()).unwrap();
                    let mut data = vec![0; size];
                    let file = inode.open_file().unwrap().into_positioned();
                    file.read_at(&ext, &mut fs, 0, &mut data).unwrap();
                    let seed = if name == "other" { 2 } else { 1 };
                    assert!(data == pattern(seed, size), "the data of {name}");
                }
                assert!(found > 0, "the file lost its name");
            }
        }
    }
}

#[test]
fn a_removed_file_stays_open() {
    for layout in LAYOUTS {
        let (volume, mut fs) = open(layout);
        let free = volume.free_blocks(&mut fs, NOW).unwrap();
        let file = volume.create_file(&mut fs, "a", &MODE, NOW).unwrap();
        volume
            .write(&mut fs, &file, 0, &pattern(1, 50_000), NOW)
            .unwrap();
        volume.create_file(&mut fs, "b", &MODE, NOW).unwrap();
        volume.rename(&mut fs, "b", "a", true, NOW).unwrap();
        volume.write(&mut fs, &file, 60_000, b"more", NOW).unwrap();
        let mut data = vec![1; 70_000];
        assert_eq!(volume.read(&mut fs, &file, 0, &mut data).unwrap(), 60_004);
        assert!(data[..50_000] == pattern(1, 50_000));
        assert!(data[50_000..60_000] == [0; 10_000] && &data[60_000..60_004] == b"more");

        // A reader that comes after a crash frees the file.
        volume.flush(&mut fs).unwrap();
        if layout.journal {
            let mut copy = Cursor::new(fs.get_ref().clone());
            assert!(matches!(
                ExtWriter::new(&mut copy, checked_locks()),
                Err(ExtError::OrphanRecoveryRequired)
            ));
            let volume = ExtWriter::recover(&mut copy, checked_locks(), NOW).unwrap();
            let image = close((volume, copy));
            assert_eq!(
                Ext::new(&mut Cursor::new(image)).unwrap().free_blocks(),
                free
            );
        }

        // The end of the changes does not wait for the handle.
        let mut volume = volume;
        volume.finish(&mut fs, NOW).unwrap();
        assert!(matches!(
            volume.read(&mut fs, &file, 0, &mut data),
            Err(ExtError::UnknownHandle)
        ));
        check(fs.get_ref());
        assert_eq!(volume.free_blocks(&mut fs, NOW).unwrap(), free);
    }
}

#[test]
fn a_large_directory_keeps_its_index() {
    for layout in [EXT3, EXT4, NO_JOURNAL] {
        let (volume, mut fs) = open(layout);
        let name = |number| format!("{number:04}{}", "n".repeat(150));
        // More names than one level of the index can lead to are too many for a
        // small volume, so the names are links of some files.
        volume.create_directory(&mut fs, "d", &MODE, NOW).unwrap();
        let file = volume.create_file(&mut fs, "file", &MODE, NOW).unwrap();
        for number in 0..900 {
            let path = format!("d/{}", name(number));
            volume.create_link(&mut fs, &file, path, NOW).unwrap();
        }
        for number in (0..900).step_by(2) {
            let path = format!("d/{}", name(number));
            volume.remove_file(&mut fs, path, NOW).unwrap();
        }
        let handle = volume.open(&mut fs, "d").unwrap();
        let flags = volume.inode(&mut fs, &handle).unwrap().flags();
        let indexed = flags.contains(crate::inode::InodeFlags::INDEX_FL);
        assert_eq!(indexed, layout.journal);
        let mut count = 0;
        let add = |_: &crate::ExtRawDirEntry<'_>| {
            count += 1;
            Ok(())
        };
        volume.list(&mut fs, &handle, add).unwrap();
        assert_eq!(count, 450);
        close((volume, fs));
    }
}

#[test]
fn an_indexed_directory_can_move() {
    let (volume, mut fs) = open(EXT4);
    volume.create_directory(&mut fs, "d", &MODE, NOW).unwrap();
    volume.create_directory(&mut fs, "to", &MODE, NOW).unwrap();
    for number in 0..40 {
        let path = format!("d/{number}{}", "n".repeat(50));
        volume.create_file(&mut fs, path, &MODE, NOW).unwrap();
    }
    volume.flush(&mut fs).unwrap();
    let handle = volume.open(&mut fs, "d").unwrap();
    let inode = volume.inode(&mut fs, &handle).unwrap();
    assert!(inode.flags().contains(crate::inode::InodeFlags::INDEX_FL));
    // Linux leaves a part of the old checksum of the names in the root.
    let root = le_u32(&inode.i_block(), 20);
    let dir = crate::orphan::Mutator::new(volume.ext(), &[])
        .unwrap()
        .current_dir_inode(&mut fs, inode.inode_number())
        .unwrap();
    let mut block = [0; 1024];
    let place = u64::from(root) * 1024;
    super::super::read_at(&mut fs, place, &mut block).unwrap();
    block[1012..1020].copy_from_slice(&[0, 0, 0, 0, 12, 0, 0, 0xDE]);
    let offset = crate::htree::DX_ROOT_COUNT_LIMIT_OFFSET;
    crate::orphan::htree_mutate::seal_index_block(volume.ext(), &dir, &mut block, offset);
    super::super::write_at(&mut fs, place, &block).unwrap();

    volume.rename(&mut fs, "d", "to/d", false, NOW).unwrap();
    close((volume, fs));
}

#[test]
fn a_full_volume_takes_what_fits() {
    for layout in LAYOUTS {
        let (volume, mut fs) = open(layout);
        let file = volume.create_file(&mut fs, "file", &MODE, NOW).unwrap();
        let data = pattern(1, 40 << 20);
        let count = volume.write(&mut fs, &file, 0, &data, NOW).unwrap();
        assert!(count < data.len());
        assert!(volume.free_blocks(&mut fs, NOW).unwrap() < 8, "{layout:?}");
        let more = volume.write(&mut fs, &file, data.len() as u64, &data, NOW);
        assert!(matches!(more, Err(ExtError::DiskFull)), "{more:?}");
        let mut found = vec![0; count + 1];
        assert_eq!(volume.read(&mut fs, &file, 0, &mut found).unwrap(), count);
        assert!(found[..count] == data[..count]);
        volume.remove_file(&mut fs, "file", NOW).unwrap();
        drop(file);
        // The space comes back as soon as a change needs it.
        let file = volume.create_file(&mut fs, "next", &MODE, NOW).unwrap();
        assert_eq!(
            volume
                .write(&mut fs, &file, 0, &data[..90_000], NOW)
                .unwrap(),
            90_000
        );
        close((volume, fs));
    }
}

#[test]
fn a_write_without_space_for_the_map_keeps_the_old_data() {
    const OLD: usize = 12 * 1024 - 100;
    const START: usize = 11 * 1024;

    let (volume, mut fs) = open(EXT2);
    let file = volume.create_file(&mut fs, "file", &MODE, NOW).unwrap();
    volume
        .write(&mut fs, &file, 0, &pattern(1, OLD), NOW)
        .unwrap();
    let large = volume.create_file(&mut fs, "large", &MODE, NOW).unwrap();
    let count = volume
        .write(&mut fs, &large, 0, &pattern(2, 8 << 20), NOW)
        .unwrap();
    volume
        .set_size(&mut fs, &large, count as u64 - 1024, NOW)
        .unwrap();
    let free = volume.free_blocks(&mut fs, NOW).unwrap();
    assert!((1..4).contains(&free), "{free}");
    for number in 1..free {
        let name = format!("{number}");
        let other = volume.create_file(&mut fs, name, &MODE, NOW).unwrap();
        volume.write(&mut fs, &other, 0, b"x", NOW).unwrap();
    }

    // The block after the twelfth one needs a block for its pointer.
    let count = volume
        .write(&mut fs, &file, START as u64, &[0xEE; 2048], NOW)
        .unwrap();
    let mut data = vec![0; 20_000];
    let size = volume.read(&mut fs, &file, 0, &mut data).unwrap();
    assert!(count < 2048 && size == OLD.max(START + count));
    assert!(data[START..START + count].iter().all(|&byte| byte == 0xEE));
    if let Some(rest) = pattern(1, OLD).get(START + count..) {
        assert!(data[START + count..size] == *rest);
    }
    drop((file, large));
    close((volume, fs));
}

#[test]
fn a_file_can_have_data_far_away() {
    for layout in [EXT3, EXT4] {
        let (volume, mut fs) = open(layout);
        let file = volume.create_file(&mut fs, "file", &MODE, NOW).unwrap();
        let places = [1_u64 << 14, 1 << 20, 5 << 30, 15 << 30];
        for place in places {
            volume
                .write(&mut fs, &file, place - 3, b"across", NOW)
                .unwrap();
        }
        for place in places {
            let mut data = [1; 8];
            volume.read(&mut fs, &file, place - 4, &mut data).unwrap();
            assert_eq!(&data[..7], b"\0across");
        }
        let too_far = volume.set_size(&mut fs, &file, 1 << 60, NOW);
        assert!(matches!(too_far, Err(ExtError::FileTooLarge)));
        volume.set_size(&mut fs, &file, (1 << 20) + 1, NOW).unwrap();
        volume.set_size(&mut fs, &file, 2 << 20, NOW).unwrap();
        let mut data = [1; 8];
        volume
            .read(&mut fs, &file, (1 << 20) - 3, &mut data)
            .unwrap();
        assert_eq!(&data, b"acro\0\0\0\0");
        let image = close((volume, fs));
        let ext = Ext::new(&mut Cursor::new(image)).unwrap();
        let large = crate::feature_flags::RoCompatFeatures::LARGE_FILE;
        assert!(ext.ro_compat.contains(large));
    }
}

#[test]
fn invalid_names_are_errors() {
    let (volume, mut fs) = open(EXT4);
    volume.create_directory(&mut fs, "d", &MODE, NOW).unwrap();
    volume.create_file(&mut fs, "d/f", &MODE, NOW).unwrap();
    let mut create = |path: &[u8]| volume.create_file(&mut fs, path, &MODE, NOW).map(drop);
    let long = [b'n'; 256];
    for path in [&b""[..], b"/", b"..", b"a\0b", &long] {
        assert!(matches!(create(path), Err(ExtError::InvalidName)));
    }
    assert!(create(&long[..255]).is_ok());
    assert!(create(b"d/\xFF\xFE").is_ok());
    assert!(matches!(create(b"d/f"), Err(ExtError::AlreadyExists)));
    assert!(matches!(create(b"x/f"), Err(ExtError::NotFound)));
    assert!(matches!(
        create(b"d/f/g"),
        Err(ExtError::NotADirectory { .. })
    ));
    let error = volume.rename(&mut fs, "d", "d/e", false, NOW);
    assert!(matches!(error, Err(ExtError::MoveIntoItself)));
    let error = volume.remove_directory(&mut fs, "d", NOW);
    assert!(matches!(error, Err(ExtError::DirectoryNotEmpty)));
    for target in [&b""[..], &[b't'; 1024]] {
        let error = volume.create_symlink(&mut fs, "link", target, &MODE, NOW);
        assert!(matches!(error, Err(ExtError::InvalidName)));
    }
    close((volume, fs));
}

#[test]
fn a_handle_of_another_volume_is_an_error() {
    let (first, mut fs) = open(EXT2);
    let file = first.create_file(&mut fs, "file", &MODE, NOW).unwrap();
    let (second, mut other) = open(EXT2);
    let error = second.write(&mut other, &file, 0, b"data", NOW);
    assert!(matches!(error, Err(ExtError::UnknownHandle)));
}

/// Changes the superblock, and sets its checksum.
fn with_superblock(layout: Layout, edit: impl FnOnce(&mut [u8; 1024])) -> Cursor<Vec<u8>> {
    let mut image = layout.format();
    let bytes: &mut [u8; 1024] = (&mut image[1024..2048]).try_into().unwrap();
    edit(bytes);
    if layout.checksums {
        let sum = compute_superblock_csum(bytes);
        bytes[0x3FC..].copy_from_slice(&sum.to_le_bytes());
    }
    Cursor::new(image)
}

#[test]
fn the_writer_refuses_volumes_that_it_would_damage() {
    let refuse = |offset: usize, bit: u8| {
        let mut fs = with_superblock(EXT4, |bytes| bytes[offset] |= bit);
        let before = fs.get_ref().clone();
        let errors = [
            ExtWriter::new(&mut fs, checked_locks()).unwrap_err(),
            ExtWriter::recover(&mut fs, checked_locks(), NOW).unwrap_err(),
        ];
        assert!(*fs.get_ref() == before, "a refused volume must not change");
        errors
    };
    for (offset, bit) in [
        (0x61, 0x01), // mmp
        (0x63, 0x80), // an unknown feature
    ] {
        for error in refuse(offset, bit) {
            let is_expected = matches!(error, ExtError::UnsupportedIncompatFeature { .. });
            assert!(is_expected, "{offset:x} {bit:x}: {error:?}");
        }
    }
    for (offset, bit) in [
        (0x65, 0x01), // quota
        (0x65, 0x10), // readonly
        (0x65, 0x20), // project
        (0x67, 0x80), // an unknown feature
    ] {
        for error in refuse(offset, bit) {
            let is_expected = matches!(error, ExtError::UnsupportedRoCompatFeature { .. });
            assert!(is_expected, "{offset:x} {bit:x}: {error:?}");
        }
    }
    for (offset, bit) in [
        (0x3A, 0x02),  // recorded errors
        (0x194, 0x01), // the number of errors
    ] {
        for error in refuse(offset, bit) {
            assert!(matches!(error, ExtError::NotWritable { .. }), "{error:?}");
        }
    }

    let mut fs = with_superblock(EXT4, |bytes| bytes[0x60] |= 4);
    assert!(matches!(
        ExtWriter::new(&mut fs, checked_locks()),
        Err(ExtError::NeedsRecovery)
    ));
    assert!(ExtWriter::recover(&mut fs, checked_locks(), NOW).is_ok());

    let mut image = EXT4.format();
    image.truncate(image.len() - 1);
    let error = ExtWriter::new(&mut Cursor::new(image), checked_locks());
    assert!(matches!(error, Err(ExtError::NotWritable { .. })));
}

#[test]
fn damaged_metadata_gives_errors_and_no_panics() {
    for (seed, layout) in (1..).zip([EXT2, EXT3, EXT2, EXT3]) {
        let (volume, mut fs) = open(layout);
        let mut runner = Runner::new(Model::of(volume.ext(), &mut fs).unwrap(), seed);
        runner.crowd(&volume, &mut fs, 40).unwrap();
        for _ in 0..120 {
            runner.step(&volume, &mut fs).unwrap();
        }
        let paths = runner.model.paths();
        runner.close_files();
        let clean = close((volume, fs));
        let mut random = Random::new(seed + 100);
        for _ in 0..60 {
            let mut image = clean.clone();
            for _ in 0..30 {
                // The first blocks of each group have its metadata, and the
                // directories come after them.
                let group = random.below(3) * 2048 + 1;
                let place = group * 1024 + random.below(if group == 1 { 120 } else { 40 } * 1024);
                // The values of a real volume do more damage than any bytes.
                image[place] = [0, 1, 2, 3, 8, 12, 0x40, 0x80, 0xF3, 0xFF][random.below(10)];
            }
            let mut fs = Cursor::new(image);
            let Ok(mut volume) = ExtWriter::recover(&mut fs, checked_locks(), NOW) else {
                continue;
            };
            for (path, _) in &paths {
                // Each result is fine, because the volume has damage.
                let Ok(file) = volume.open(&mut fs, path) else {
                    continue;
                };
                let mut data = [0; 3000];
                let _ = volume.read(&mut fs, &file, 0, &mut data);
                let _ = match random.below(6) {
                    0 => volume.write(&mut fs, &file, 2000, &data, NOW).map(drop),
                    1 => volume.set_size(&mut fs, &file, 1500, NOW),
                    2 => volume.remove_file(&mut fs, path, NOW),
                    3 => volume.remove_directory(&mut fs, path, NOW),
                    4 => volume.rename(&mut fs, path, format!("{path}x"), true, NOW),
                    _ => volume
                        .create_file(&mut fs, format!("{path}/new"), &MODE, NOW)
                        .map(drop),
                };
            }
            let _ = volume.finish(&mut fs, NOW);
        }
    }
}
