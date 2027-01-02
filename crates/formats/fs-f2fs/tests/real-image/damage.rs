//! Damaged images: no panic, no endless loop and no unlimited memory.

use std::sync::atomic::{AtomicU64, Ordering};

use fs_f2fs::io::{NoProgress, ReadAt, Result};
use fs_f2fs::{F2fs, F2fsFileType, F2fsRecord};

use crate::fixture;

/// Changes some bytes of an image and counts the bytes that the parser reads.
struct Damaged<'i> {
    image: &'i [u8],
    /// The changed bytes, by offset.
    changes: Vec<(u64, u8)>,
    read: AtomicU64,
}

impl ReadAt for Damaged<'_> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let count = self.image.read_at(offset, buffer)?;
        let read = self.read.fetch_add(count as u64, Ordering::Relaxed);
        assert!(read < 1 << 32, "the parser reads the image again and again");
        let start = self.changes.partition_point(|(at, _)| *at < offset);
        for (at, value) in &self.changes[start..] {
            match usize::try_from(at - offset) {
                Ok(index) if index < count => buffer[index] = *value,
                _ => break,
            }
        }
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        self.image.size()
    }
}

/// A small generator, so that each run has the same damage.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }
}

/// Uses each operation. The results have no meaning.
fn use_volume(mut volume: F2fs<Damaged<'_>>) {
    fixture::add_keys(&mut volume);
    let mut names = 0_u32;
    let mut numbers = Vec::new();
    let _ = volume.scan(&mut NoProgress, |record| match record {
        F2fsRecord::Inode(inode) => numbers.push((inode.number(), inode.file_type())),
        F2fsRecord::Name { .. } => names += 1,
    });
    assert!(
        names < 2_000_000,
        "the names need more memory than the image"
    );
    let mut buffer = vec![0; 100_000];
    for (number, file_type) in numbers.into_iter().step_by(3) {
        let _ = volume.xattrs(number);
        match file_type {
            F2fsFileType::Directory => {
                let _ = volume.read_dir(number);
                let _ = volume.lookup(number, b"absent");
            }
            F2fsFileType::SymbolicLink => {
                let _ = volume.read_link(number);
            }
            _ => {
                if let Ok(file) = volume.open_file(number) {
                    for offset in [0, 200_001, 8 << 20, 9 << 30, file.inode().size() / 2] {
                        let _ = file.read_at(&volume, offset, &mut buffer);
                    }
                }
            }
        }
    }
}

/// Damages `count` bytes of the blocks that are not empty.
fn damage(image: &[u8], rounds: u64, count: u64) {
    let used: Vec<_> = (0_u64..)
        .zip(image.chunks(4096))
        .filter(|(_, block)| block.iter().any(|byte| *byte != 0))
        .map(|(index, _)| index * 4096)
        .collect();
    for round in 0..rounds {
        let mut numbers = Numbers(0x9E37_79B9_7F4A_7C15 ^ (round + 1));
        let changes = (0..count).map(|_| {
            let block = used[usize::try_from(numbers.next(used.len() as u64)).expect("an index")];
            // The start of a block and its end have most of the structures.
            let within = match numbers.next(4) {
                0 => numbers.next(400),
                1 => 4095 - numbers.next(50),
                _ => numbers.next(4096),
            };
            let value = match numbers.next(3) {
                0 => 0xFF,
                1 => 0,
                _ => numbers.next(256),
            };
            (block + within, u8::try_from(value).expect("a byte"))
        });
        let mut changes: Vec<_> = changes.collect();
        changes.sort_unstable();
        let source = Damaged {
            image,
            changes,
            read: AtomicU64::new(0),
        };
        if let Ok(volume) = F2fs::new(source) {
            use_volume(volume);
        }
    }
}

#[test]
fn a_damaged_volume_ends_with_an_error() {
    damage(fixture::features(), 12, 40);
    damage(fixture::features(), 12, 2000);
}

#[test]
fn a_damaged_chain_of_nodes_ends_with_an_error() {
    damage(fixture::unclean(), 40, 30);
    damage(fixture::unclean(), 20, 600);
}

#[test]
fn a_volume_without_its_end_has_no_panic() {
    let image = fixture::features();
    for length in [
        0,
        1000,
        3000,
        4096,
        9000,
        3 << 20,
        9 << 20,
        20 << 20,
        40 << 20,
    ] {
        let source = Damaged {
            image: &image[..length],
            changes: Vec::new(),
            read: AtomicU64::new(0),
        };
        if let Ok(volume) = F2fs::new(source) {
            use_volume(volume);
        }
    }
}
