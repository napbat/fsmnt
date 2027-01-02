//! Crashes and write errors at each write of a list of operations.

use fs_exfat::{ExFatError, ExFatWriter, Result};
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::{CrashDrive, checked_locks};

use crate::support::{FLAGS, LAYOUTS, TIME, check, pattern};

/// Runs operations that use each path of the writer. An operation can fail,
/// and the others go on.
///
/// With `is_flushed`, each operation is a group of its own. Without it, one group has many
/// of them.
fn run(volume: &mut ExFatWriter, fs: &mut CrashDrive, is_flushed: bool) -> Vec<ExFatError> {
    type Step = fn(&mut ExFatWriter, &mut CrashDrive) -> Result<()>;
    fn fill(volume: &mut ExFatWriter, fs: &mut CrashDrive, path: &str, seed: u8) -> Result<()> {
        let file = volume.create_file(fs, path, TIME)?;
        volume.write(fs, &file, 0, &pattern(seed, 2500), TIME)?;
        volume.write(fs, &file, 4000, &pattern(seed, 1000), TIME)?;
        Ok(())
    }
    let steps: [Step; 19] = [
        |volume, fs| volume.create_directory(fs, "one", TIME),
        |volume, fs| volume.create_directory(fs, "one/a directory below", TIME),
        |volume, fs| fill(volume, fs, "FIRST", 1),
        |volume, fs| fill(volume, fs, "one/second file with a long name", 2),
        |volume, fs| {
            // The directory grows.
            for number in 0..12 {
                volume.create_file(fs, &format!("one/some file {number}"), TIME)?;
            }
            Ok(())
        },
        |volume, fs| {
            let file = volume.open(fs, "FIRST")?;
            volume.set_size(fs, &file, 1000, TIME)?;
            volume.set_size(fs, &file, 6000, TIME)
        },
        |volume, fs| volume.rename(fs, "one/a directory below", "moved", false),
        |volume, fs| volume.rename(fs, "FIRST", "moved/first file with a name", false),
        |volume, fs| fill(volume, fs, "NEW", 3),
        |volume, fs| {
            volume.rename(fs, "NEW", "one/second file with a long name", true)?;
            fill(volume, fs, "NEW", 4)?;
            volume.rename(fs, "NEW", "moved/FIRST FILE with a name", true)
        },
        |volume, fs| {
            let file = volume.open(fs, "one/second file with a long name")?;
            volume.remove_file(fs, "one/second file with a long name")?;
            volume.write(fs, &file, 5000, b"more", TIME)?;
            Ok(())
        },
        |volume, fs| volume.set_label(fs, "first label"),
        |volume, fs| fill(volume, fs, "LAST", 5),
        |volume, fs| volume.set_label(fs, "second"),
        |volume, fs| volume.set_label(fs, ""),
        |volume, fs| {
            // Two files that take turns are not contiguous.
            let first = volume.create_file(fs, "first of two", TIME)?;
            let second = volume.create_file(fs, "second of two", TIME)?;
            for index in 0..4 {
                for file in [&first, &second] {
                    volume.write(fs, file, index * 5000, &pattern(6, 5000), TIME)?;
                }
            }
            volume.set_size(fs, &first, 5500, TIME)?;
            volume.set_size(fs, &first, 30_000, TIME)?;
            volume.write(fs, &first, 29_000, &pattern(7, 2000), TIME)?;
            volume.remove_file(fs, "second of two")
        },
        |volume, fs| {
            // A name of 255 letters needs more than one sector.
            let long = "long ".repeat(50) + "names";
            volume.create_file(fs, &long, TIME)?;
            volume.create_directory(fs, &format!("one/{long}"), TIME)?;
            volume.rename(fs, &long, &format!("one/{long}/{long}"), false)?;
            volume.create_file(fs, "short", TIME)?;
            volume.create_file(fs, &long, TIME)?;
            Ok(())
        },
        |volume, fs| volume.remove_file(fs, "one/some file 3"),
        |volume, fs| {
            volume.create_directory(fs, "gone", TIME)?;
            volume.remove_directory(fs, "gone")
        },
    ];
    steps
        .iter()
        .filter_map(|step| {
            let result = step(volume, fs);
            let flushed = if is_flushed { volume.flush(fs) } else { Ok(()) };
            result.and(flushed).err()
        })
        .collect()
}

fn both(layouts: &[EmptyExFat]) -> impl Iterator<Item = (EmptyExFat, bool)> {
    let layouts = layouts.iter();
    layouts.flat_map(|&layout| [(layout, false), (layout, true)])
}

#[test]
fn a_crash_loses_only_clusters() {
    for (layout, is_flushed) in both(&LAYOUTS) {
        let mut fs = CrashDrive::new(layout.build()).with_sector_size(layout.sector_size as usize);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let errors = run(&mut volume, &mut fs, is_flushed);
        assert!(errors.is_empty(), "{errors:?}");
        volume.finish(&mut fs).expect("finish");

        fs.for_each_crash(20, |image, _| {
            check(image);
        });
        assert_eq!(check(fs.image()).lost, 0);
        let counts = (fs.write_count(), fs.flush_count());
        assert!(counts.0 > 50 && counts.1 > 8, "{counts:?}");
    }
}

#[test]
fn a_write_error_keeps_the_volume_consistent() {
    for (layout, is_flushed) in both(&LAYOUTS) {
        let mut fail_at = 0;
        loop {
            let mut fs = CrashDrive::new(layout.build())
                .with_sector_size(layout.sector_size as usize)
                .with_failure(fail_at);
            let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
            run(&mut volume, &mut fs, is_flushed);
            if volume.finish(&mut fs).is_err() {
                volume.finish(&mut fs).expect("finish again");
            }
            let found = check(fs.image());
            if found.lost > 0 {
                assert_eq!(fs.image()[FLAGS], 2, "the volume needs a check");
            }
            if fs.write_count() <= fail_at {
                break;
            }
            fail_at += 1;
        }
        assert!(fail_at > 50);
    }
}

/// What a flush made durable survives all later stops.
#[test]
fn a_crash_keeps_the_files_of_the_last_flush() {
    for (layout, is_flushed) in both(&LAYOUTS) {
        let mut fs = CrashDrive::new(layout.build()).with_sector_size(layout.sector_size as usize);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        volume
            .create_directory(&mut fs, "kept", TIME)
            .expect("create");
        let content = pattern(9, 7000);
        for path in ["kept/first", "kept/second file"] {
            let file = volume.create_file(&mut fs, path, TIME).expect("create");
            for (index, part) in content.chunks(600).enumerate() {
                let count = volume.write(&mut fs, &file, index as u64 * 600, part, TIME);
                assert_eq!(count.expect("write"), part.len());
            }
        }
        volume.flush(&mut fs).expect("flush");
        let flushes = fs.flush_count();
        let errors = run(&mut volume, &mut fs, is_flushed);
        assert!(errors.is_empty(), "{errors:?}");
        volume.finish(&mut fs).expect("finish");
        fs.for_each_crash(4, |image, before| {
            let found = check(image);
            if before >= flushes {
                assert!(found.files["/kept/first"] == content);
                assert!(found.files["/kept/second file"] == content);
            }
        });
    }
}

/// Files of an almost full volume get clusters that were free a moment ago, and chains
/// with pieces in all parts of the table.
#[test]
fn a_crash_on_a_full_volume_gives_no_cluster_to_two_files() {
    for layout in LAYOUTS {
        let mut fs = CrashDrive::new(layout.build()).with_sector_size(layout.sector_size as usize);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let cluster = volume.exfat().cluster_size() as usize;
        let count = volume.free_clusters() as usize;
        // Small files between large ones use the whole volume.
        let part = count / 12 - 1;
        let paths: Vec<_> = (0..12).map(|index| format!("file {index}")).collect();
        let mut files = Vec::new();
        for (path, seed) in paths.iter().zip(10..) {
            let file = volume.create_file(&mut fs, path, TIME).expect("create");
            let data = pattern(seed, part * cluster);
            volume.write(&mut fs, &file, 0, &data, TIME).expect("write");
            files.push(file);
        }
        volume.flush(&mut fs).expect("flush");
        for round in 0..30_usize {
            let (gone, longer) = (round * 7 % 12, (round * 7 + 1 + round % 10) % 12);
            volume
                .set_size(&mut fs, &files[gone], (cluster * (round % 3)) as u64, TIME)
                .expect("cut");
            let size = volume.size(&files[longer]).expect("the size");
            for step in 0..part / 3 {
                let offset = size + (step * cluster) as u64;
                let data = pattern(40, cluster);
                match volume.write(&mut fs, &files[longer], offset, &data, TIME) {
                    Ok(_) => {}
                    Err(ExFatError::DiskFull) => break,
                    Err(error) => panic!("{error}"),
                }
            }
            if round % 8 == 7 {
                let path = &paths[gone];
                volume.remove_file(&mut fs, path).expect("remove");
                files[gone] = volume.create_file(&mut fs, path, TIME).expect("create");
            }
            if round % 5 == 4 {
                volume.flush(&mut fs).expect("flush");
            }
        }
        volume.finish(&mut fs).expect("finish");
        fs.for_each_crash(40, |image, _| {
            check(image);
        });
        assert_eq!(check(fs.image()).lost, 0);
    }
}

#[test]
fn a_damaged_volume_gives_errors_and_no_panic() {
    let mut state = 1_u32;
    let mut random = |limit: usize| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        usize::try_from(state).expect("a value of 32 bits") % limit
    };
    for layout in LAYOUTS {
        let mut fs = CrashDrive::new(layout.build()).with_sector_size(layout.sector_size as usize);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        run(&mut volume, &mut fs, true);
        volume.finish(&mut fs).expect("finish");
        let clean = fs.image().to_vec();
        // The FAT, the bitmap and the first directories, without the up-case
        // table, whose checksum finds each damage.
        let index = |offset| usize::try_from(offset).expect("a small volume");
        let fat = index(layout.fat_offset());
        let heap = index(layout.heap_offset());
        let root = volume.exfat().root_directory_cluster();
        let root = volume
            .exfat()
            .cluster_offset(root)
            .expect("a valid cluster");
        let root = usize::try_from(root).expect("a small volume");
        for _ in 0..400 {
            let mut image = clean.clone();
            for _ in 0..20 {
                let place = match random(3) {
                    0 => fat + random(4 * index(layout.clusters)),
                    1 => heap + random(index(layout.clusters) / 8),
                    _ => root + random(8192),
                };
                // The values of a real volume do more damage than any bytes.
                image[place] = [0, 1, 2, 3, 20, 0x05, 0x85, 0xC0, 0xC1, 0xFF][random(10)];
            }
            let mut fs = CrashDrive::new(image);
            if let Ok(mut volume) = ExFatWriter::new(&mut fs, checked_locks()) {
                run(&mut volume, &mut fs, true);
                // The result can be an error, because the volume is damaged.
                let _ = volume.finish(&mut fs);
            }
        }
    }
}
