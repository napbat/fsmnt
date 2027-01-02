//! Many threads that use one volume.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::io::{ReadAt, ReadCursor};
use fsmnt_testkit::{
    BlockingSource, Cursor, DataSource, FailingAllocator, SharedImage, at_unlock, checked_locks,
    fail_each_allocation, stress,
};

use super::check::check;
use super::format::{EXT2, EXT3, EXT4, LARGE_BLOCKS, LAYOUTS, Layout};
use super::model::{pattern, time};
use crate::io::ErrorKind;
use crate::{Ext, ExtCreate, ExtError, ExtHandle, ExtWriter};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

const NOW: crate::ExtTimestamp = time(1_700_000_000);
const MODE: ExtCreate = ExtCreate {
    mode: 0o644,
    uid: 0,
    gid: 0,
    accessed: None,
    modified: None,
    created: None,
};

fn bytes(image: &SharedImage) -> Vec<u8> {
    let size = usize::try_from(image.size().unwrap()).unwrap();
    let mut bytes = vec![0; size];
    image.read_exact_at(0, &mut bytes).unwrap();
    bytes
}

/// Ends the work, and checks the volume.
fn close(volume: &mut ExtWriter, image: &SharedImage) {
    volume.finish(&mut ReadCursor::new(image), NOW).unwrap();
    check(&bytes(image));
}

#[test]
fn threads_that_change_their_own_files_do_not_disturb_each_other() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.format());
        let mut volume = ExtWriter::new(&mut ReadCursor::new(&image), checked_locks()).unwrap();
        stress(6, 60, |thread, random| {
            let mut fs = ReadCursor::new(&image);
            let name = |number: usize| format!("{thread}-{number}");
            let (path, other) = (name(random.below(4)), name(4 + random.below(4)));
            let data = pattern(random.below(200), 1 + random.below(40_000));
            let offset = random.below(5000);
            let file = match volume.create_file(&mut fs, &path, &MODE, NOW) {
                Ok(file) => file,
                Err(ExtError::AlreadyExists) => volume.open(&mut fs, &path).unwrap(),
                Err(error) => panic!("{error:?}"),
            };
            volume.set_size(&mut fs, &file, 0, NOW).unwrap();
            volume
                .write(&mut fs, &file, offset as u64, &data, NOW)
                .unwrap();
            volume.rename(&mut fs, &path, &other, true, NOW).unwrap();
            if random.below(3) == 0 {
                volume.remove_file(&mut fs, &other, NOW).unwrap();
            }
            if random.below(8) == 0 {
                volume.sync(&mut fs).unwrap();
            }
            // The data stays also if the file has no name.
            let mut found = vec![1; offset + data.len() + 1];
            let count = volume.read(&mut fs, &file, 0, &mut found).unwrap();
            assert_eq!(count, offset + data.len());
            assert!(found[..offset].iter().all(|&byte| byte == 0));
            assert!(found[offset..count] == data);
        });
        close(&mut volume, &image);
    }
}

/// A system can stop a thread while it frees a file. Another file can have the same inode
/// then, and lose its name too.
#[test]
fn a_new_file_can_have_the_inode_of_one_that_just_became_free() {
    for layout in [EXT2, EXT4] {
        for number in 0.. {
            let image = SharedImage::new(layout.format());
            let mut fs = ReadCursor::new(&image);
            let mut volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
            let data = pattern(1, 3000);
            let old = volume.create_file(&mut fs, "old", &MODE, NOW).unwrap();
            volume.write(&mut fs, &old, 0, &data, NOW).unwrap();
            let kept = Mutex::new(None);
            let free = || {
                let mut fs = ReadCursor::new(&image);
                volume.remove_file(&mut fs, "old", NOW).unwrap();
                drop(old);
                volume.free_blocks(&mut fs, NOW).unwrap();
            };
            let replace = || {
                let mut fs = ReadCursor::new(&image);
                let new = volume.create_file(&mut fs, "new", &MODE, NOW).unwrap();
                volume.write(&mut fs, &new, 0, &data, NOW).unwrap();
                volume.create_file(&mut fs, "other", &MODE, NOW).unwrap();
                volume.rename(&mut fs, "other", "new", true, NOW).unwrap();
                *kept.lock().unwrap() = Some(new);
            };
            let is_reached = at_unlock(number, free, replace);
            if let Some(new) = kept.into_inner().unwrap() {
                let mut found = vec![0; data.len()];
                volume.read(&mut fs, &new, 0, &mut found).unwrap();
                assert!(found == data);
            }
            close(&mut volume, &image);
            if !is_reached {
                assert!(number > 2);
                break;
            }
        }
    }
}

#[test]
fn threads_that_grow_one_file_keep_all_bytes() {
    const PIECE: usize = 700;

    for layout in [EXT2, EXT3, EXT4, LARGE_BLOCKS] {
        let image = SharedImage::new(layout.format());
        let mut volume = ExtWriter::new(&mut ReadCursor::new(&image), checked_locks()).unwrap();
        let file = volume
            .create_file(&mut ReadCursor::new(&image), "file", &MODE, NOW)
            .unwrap();
        // Each piece has one writer. Two of them share most blocks.
        let next = AtomicUsize::new(0);
        stress(8, 100, |_, random| {
            let mut fs = ReadCursor::new(&image);
            let number = next.fetch_add(1, Ordering::Relaxed) ^ 7;
            let data = pattern(number, PIECE);
            let offset = (number * PIECE) as u64;
            volume.write(&mut fs, &file, offset, &data, NOW).unwrap();
            if random.below(20) == 0 {
                volume.sync(&mut fs).unwrap();
            }
            let mut found = vec![0; PIECE];
            let count = volume.read(&mut fs, &file, offset, &mut found).unwrap();
            assert_eq!(count, PIECE);
            assert!(found == data);
            // Another piece has its data, or is still a hole.
            let other = random.below(800);
            let offset = (other * PIECE) as u64;
            let count = volume.read(&mut fs, &file, offset, &mut found).unwrap();
            let data = pattern(other, PIECE);
            assert!((0..count).all(|index| [0, data[index]].contains(&found[index])));
        });
        let mut found = vec![0; 800 * PIECE + 1];
        let mut fs = ReadCursor::new(&image);
        let count = volume.read(&mut fs, &file, 0, &mut found).unwrap();
        assert_eq!(count, 800 * PIECE);
        for number in 0..800 {
            assert!(found[number * PIECE..][..PIECE] == pattern(number, PIECE));
        }
        close(&mut volume, &image);
    }
}

#[test]
fn reads_see_one_state_while_others_cut_and_remove() {
    let image = SharedImage::new(EXT4.format());
    let mut volume = ExtWriter::new(&mut ReadCursor::new(&image), checked_locks()).unwrap();
    let store = |fs: &mut ReadCursor<'_, SharedImage>, file: &ExtHandle, value: u8| {
        volume
            .write(fs, file, 0, &vec![value; 30_000], NOW)
            .unwrap();
    };
    for name in ["a", "b"] {
        let mut fs = ReadCursor::new(&image);
        let file = volume.create_file(&mut fs, name, &MODE, NOW).unwrap();
        store(&mut fs, &file, name.as_bytes()[0]);
    }
    stress(6, 80, |thread, random| {
        let mut fs = ReadCursor::new(&image);
        let name = ["a", "b"][random.below(2)];
        let value = name.as_bytes()[0];
        let Ok(file) = volume.open(&mut fs, name) else {
            return;
        };
        if thread < 3 {
            // Blocks that are free again must not show the data of the other file.
            let mut found = vec![value; 30_000];
            let count = volume.read(&mut fs, &file, 0, &mut found).unwrap();
            assert!(found[..count].iter().all(|byte| [0, value].contains(byte)));
            return;
        }
        match random.below(3) {
            0 => store(&mut fs, &file, value),
            1 => volume
                .set_size(&mut fs, &file, random.below(30_000) as u64, NOW)
                .unwrap(),
            _ => {
                let new = format!("new{thread}");
                let file = volume.create_file(&mut fs, &new, &MODE, NOW).unwrap();
                store(&mut fs, &file, value);
                volume.rename(&mut fs, &new, name, true, NOW).unwrap();
            }
        }
    });
    close(&mut volume, &image);
}

#[test]
fn a_rename_is_one_step_for_other_threads() {
    let image = SharedImage::new(EXT4.format());
    let mut volume = ExtWriter::new(&mut ReadCursor::new(&image), checked_locks()).unwrap();
    for name in ["d", "e"] {
        let mut fs = ReadCursor::new(&image);
        volume.create_directory(&mut fs, name, &MODE, NOW).unwrap();
    }
    volume
        .create_file(&mut ReadCursor::new(&image), "d/file", &MODE, NOW)
        .unwrap();
    stress(4, 150, |thread, random| {
        let mut fs = ReadCursor::new(&image);
        if thread > 0 {
            let directory = volume.open(&mut fs, ["d", "e"][random.below(2)]).unwrap();
            let mut count = 0;
            let add = |_: &crate::ExtRawDirEntry<'_>| {
                count += 1;
                Ok(())
            };
            volume.list(&mut fs, &directory, add).unwrap();
            assert!(count < 2);
            return;
        }
        let (from, to) = match volume.open(&mut fs, "d/file") {
            Ok(_) => ("d/file", "e/file"),
            Err(_) => ("e/file", "d/file"),
        };
        volume.rename(&mut fs, from, to, false, NOW).unwrap();
    });
    close(&mut volume, &image);
}

/// Makes a volume with two files on the disk. Returns it with the handles and
/// the place of the data of the first file in the volume.
fn two_files(layout: Layout) -> (Vec<u8>, core::ops::Range<u64>) {
    let mut fs = Cursor::new(layout.format());
    let mut volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
    for name in ["first", "second"] {
        let file = volume.create_file(&mut fs, name, &MODE, NOW).unwrap();
        volume
            .write(&mut fs, &file, 0, &pattern(1, 20_000), NOW)
            .unwrap();
    }
    volume.finish(&mut fs, NOW).unwrap();
    let ext = Ext::new(&mut fs).unwrap();
    let entry = ext.root_directory().lookup(&mut fs, b"first").unwrap();
    let file = ext.inode(&mut fs, entry.inode_number).unwrap();
    let file = file.open_file().unwrap();
    let place = file.logical_to_physical_block(&mut fs, 0).unwrap();
    let start = place * u64::from(ext.block_size());
    (fs.into_inner(), start..start + 4096)
}

#[test]
fn a_write_that_waits_for_the_device_stops_nobody_else() {
    for layout in LAYOUTS {
        let (image, place) = two_files(layout);
        let (source, gate) = BlockingSource::new(SharedImage::new(image.clone()));
        let source = DataSource::new(source, place.clone());
        let mut volume = ExtWriter::new(&mut ReadCursor::new(&source), checked_locks()).unwrap();
        let open = |name| volume.open(&mut ReadCursor::new(&source), name).unwrap();
        let (first, second) = (open("first"), open("second"));
        let write = |file: &ExtHandle, offset| {
            let mut fs = ReadCursor::new(&source);
            volume.write(&mut fs, file, offset, &[7; 3000], NOW)
        };
        let others = || {
            let mut fs = ReadCursor::new(&source);
            // Another file: in its blocks, and with new ones.
            write(&second, 0).unwrap();
            write(&second, 30_000).unwrap();
            volume.create_file(&mut fs, "new", &MODE, NOW).unwrap();
            volume
                .rename(&mut fs, "first", "moved", false, NOW)
                .unwrap();
            // Another part of the same file.
            write(&first, 9000).unwrap();
            volume.sync(&mut fs).unwrap();
            let mut data = vec![0; 20_000];
            volume.read(&mut fs, &first, 0, &mut data).unwrap()
        };
        let waits = || write(&first, 0);
        let (written, read) = gate.finishes_during_write(place, waits, others);
        assert_eq!((written.unwrap(), read), (3000, 20_000));
        drop((first, second));
        let mut fs = ReadCursor::new(&source);
        volume.finish(&mut fs, NOW).unwrap();
        let mut image = vec![0; image.len()];
        source.read_exact_at(0, &mut image).unwrap();
        check(&image);
    }
}

#[test]
fn one_transaction_has_the_operations_of_all_threads() {
    let image = SharedImage::new(EXT4.format());
    let mut volume = ExtWriter::new(&mut ReadCursor::new(&image), checked_locks()).unwrap();
    stress(6, 5, |thread, random| {
        let mut fs = ReadCursor::new(&image);
        let name = format!("{thread}-{}", random.next());
        let file = volume.create_file(&mut fs, name, &MODE, NOW).unwrap();
        volume.write(&mut fs, &file, 0, &[1; 1000], NOW).unwrap();
    });
    let committed = || volume.log.as_ref().unwrap().share().committed;
    assert_eq!(committed(), 0);
    stress(6, 1, |_, _| {
        volume.sync(&mut ReadCursor::new(&image)).unwrap();
    });
    assert_eq!(committed(), 1);
    close(&mut volume, &image);
}

fn is_out_of_memory(error: &ExtError) -> bool {
    match error {
        ExtError::OutOfMemory => true,
        ExtError::Io(error) => fsmnt_parser_core::io_error_kind(error) == ErrorKind::OutOfMemory,
        _ => false,
    }
}

/// Each operation one time.
fn work(volume: &ExtWriter, fs: &mut Cursor<Vec<u8>>) -> crate::Result<()> {
    volume.create_directory(fs, "d", &MODE, NOW)?;
    for number in 0..14 {
        let mut name = [b'n'; 90];
        name[..3].copy_from_slice(&[b'd', b'/', b'a' + number]);
        volume.create_file(fs, name, &MODE, NOW)?;
    }
    let file = volume.create_file(fs, "a", &MODE, NOW)?;
    for place in [0, 5000, 90_000] {
        volume.write(fs, &file, place, &[1; 3000], NOW)?;
    }
    volume.sync(fs)?;
    volume.set_size(fs, &file, 6000, NOW)?;
    volume.create_symlink(fs, "l", [b't'; 120], &MODE, NOW)?;
    volume.create_link(fs, &file, "d/b", NOW)?;
    volume.rename(fs, "l", "d/b", true, NOW)?;
    volume.remove_file(fs, "a", NOW)?;
    volume.read(fs, &file, 0, &mut [0; 100])?;
    drop(file);
    volume.flush(fs)
}

#[test]
fn an_operation_without_memory_is_an_error_and_has_no_effect() {
    for layout in [EXT4, EXT2] {
        fail_each_allocation(
            || {
                let mut fs = Cursor::new(layout.format());
                let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
                (volume, fs)
            },
            |(mut volume, mut fs)| {
                let result = work(&volume, &mut fs);
                // The writer still works, and the volume has no damage.
                if result.is_err() {
                    volume.finish(&mut fs, NOW)?;
                    check(fs.get_ref());
                }
                result
            },
            is_out_of_memory,
        );
    }
}

#[test]
fn an_open_needs_only_memory_that_can_fail() {
    fail_each_allocation(
        || Cursor::new(EXT4.format()),
        |mut fs| ExtWriter::new(&mut fs, checked_locks()).map(drop),
        is_out_of_memory,
    );
}

#[test]
#[cfg(not(debug_assertions))]
fn a_change_needs_little_stack() {
    let mut fs = Cursor::new(EXT4.format());
    let (volume, depth) =
        fsmnt_testkit::stack_depth(|| ExtWriter::new(&mut fs, checked_locks()).unwrap());
    // A system opens a volume with an almost empty stack.
    assert!(depth < 12 << 10, "open: {depth} bytes");
    let ((), depth) = fsmnt_testkit::stack_depth(|| work(&volume, &mut fs).unwrap());
    assert!(depth < 10 << 10, "{depth} bytes");
}
