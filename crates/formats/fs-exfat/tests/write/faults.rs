//! Crashes and write errors at each write of a list of operations.

use fs_exfat::io::{self, Read, Seek, SeekFrom, Write};
use fs_exfat::{ExFatError, ExFatWriter, Result};
use fsmnt_testkit::{Cursor, checked_locks};

use crate::support::{FLAGS, LAYOUTS, TIME, check, pattern};

/// A source that records each write, and can fail one of them.
struct Faulty {
    inner: Cursor<Vec<u8>>,
    writes: Vec<(u64, Vec<u8>)>,
    fail_at: Option<usize>,
    count: usize,
}

impl Faulty {
    fn new(image: Vec<u8>, fail_at: Option<usize>) -> Self {
        Self {
            inner: Cursor::new(image),
            writes: Vec::new(),
            fail_at,
            count: 0,
        }
    }
}

impl Read for Faulty {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Seek for Faulty {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

impl Write for Faulty {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.count += 1;
        if self.fail_at == Some(self.count - 1) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.writes.push((self.inner.position(), data.to_vec()));
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs operations that use each path of the writer. An operation can fail,
/// and the others go on.
fn run(volume: &mut ExFatWriter, fs: &mut Faulty) -> Vec<ExFatError> {
    type Step = fn(&mut ExFatWriter, &mut Faulty) -> Result<()>;
    fn fill(volume: &mut ExFatWriter, fs: &mut Faulty, path: &str, seed: u8) -> Result<()> {
        let file = volume.create_file(fs, path, TIME)?;
        volume.write(fs, &file, 0, &pattern(seed, 2500), TIME)?;
        volume.write(fs, &file, 4000, &pattern(seed, 1000), TIME)?;
        Ok(())
    }
    let steps: [Step; 16] = [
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
        |volume, fs| fill(volume, fs, "LAST", 5),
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
        .filter_map(|step| step(volume, fs).err())
        .collect()
}

#[test]
fn a_crash_loses_only_clusters() {
    for layout in LAYOUTS {
        let mut image = layout.build();
        let mut fs = Faulty::new(image.clone(), None);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let errors = run(&mut volume, &mut fs);
        assert!(errors.is_empty(), "{errors:?}");
        volume.finish(&mut fs).expect("finish");

        let mut lost = 0;
        for (offset, data) in &fs.writes {
            let offset = usize::try_from(*offset).expect("a small volume");
            image[offset..offset + data.len()].copy_from_slice(data);
            lost = check(&image).lost;
        }
        assert_eq!(lost, 0);
        assert!(image == *fs.inner.get_ref());
    }
}

#[test]
fn a_write_error_keeps_the_volume_consistent() {
    for layout in LAYOUTS {
        let mut fail_at = 0;
        loop {
            let mut fs = Faulty::new(layout.build(), Some(fail_at));
            let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
            run(&mut volume, &mut fs);
            if volume.finish(&mut fs).is_err() {
                volume.finish(&mut fs).expect("finish again");
            }
            let found = check(fs.inner.get_ref());
            if found.lost > 0 {
                assert_eq!(fs.inner.get_ref()[FLAGS], 2, "the volume needs a check");
            }
            if fs.count <= fail_at {
                break;
            }
            fail_at += 1;
        }
        assert!(fail_at > 100);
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
        let mut fs = Faulty::new(layout.build(), None);
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        run(&mut volume, &mut fs);
        volume.finish(&mut fs).expect("finish");
        let clean = fs.inner.into_inner();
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
            let mut fs = Faulty::new(image, None);
            if let Ok(mut volume) = ExFatWriter::new(&mut fs, checked_locks()) {
                run(&mut volume, &mut fs);
                // The result can be an error, because the volume is damaged.
                let _ = volume.finish(&mut fs);
            }
        }
    }
}
