//! Damaged volumes, a small stack, and no memory.

use fs_ext::{Ext, ExtError};
use fsmnt_testkit::{Cursor, Random, fail_each_allocation, stack_depth};

use super::{find, image, read};

/// The most stack that an operation may use. A build without optimization needs several
/// times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    48 * 1024
} else {
    7 * 1024
};

/// The blocks of a volume with metadata, which a wrong value can lead anywhere.
fn metadata(image: &[u8]) -> Vec<usize> {
    let blocks = image.chunks(1024).enumerate();
    blocks
        .filter(|(_, block)| block.iter().any(|byte| *byte != 0) && !block.is_ascii())
        .map(|(index, _)| index * 1024)
        .collect()
}

#[test]
fn a_damaged_volume_has_a_limit() {
    for name in ["ext2-full", "ext4-wrapped"] {
        let original = image(name);
        let blocks = metadata(&original);
        let mut random = Random::new(7);
        let mut opened = 0;
        for _ in 0..150 {
            let mut image = original.clone();
            for _ in 0..=random.below(40) {
                let place = blocks[random.below(blocks.len())] + random.below(256) * 4;
                let value = match random.below(4) {
                    0 => 0,
                    1 => u32::MAX,
                    2 => u32::try_from(random.below(20_000)).expect("a small number"),
                    _ => 1 << random.below(32),
                };
                image[place..place + 4].copy_from_slice(&value.to_le_bytes());
            }
            let length = image.len();
            let mut image = Cursor::new(image);
            let Ok(ext) = Ext::open_lenient(&mut image) else {
                continue;
            };
            opened += 1;
            let found = find(&ext, &mut image).expect("damage is not an error");
            assert!(found.files().len() < 20_000);
            for file in found
                .files()
                .iter()
                .filter(|file| file.size <= length as u64)
            {
                // A wrong place is an error.
                drop(read(&ext, &mut image, file));
            }
        }
        assert!(opened > 50, "{name}: {opened}");
    }
}

#[test]
fn no_memory_is_an_error() {
    let mut image = Cursor::new(image("ext2-full"));
    let ext = Ext::new(&mut image).expect("a clean volume");
    let count = fail_each_allocation(
        || image.clone(),
        |mut image| find(&ext, &mut image),
        |error| matches!(error, ExtError::OutOfMemory),
    );
    assert!(count > 50, "{count}");
}

#[test]
fn the_stack_is_small() {
    for name in ["ext2-full", "ext4-full"] {
        let mut image = Cursor::new(image(name));
        let ext = Ext::new(&mut image).expect("a clean volume");
        let ((), empty) = stack_depth(|| ());
        let (found, depth) = stack_depth(|| find(&ext, &mut image));
        found.expect("the deleted files");
        let depth = depth - empty;
        assert!(depth < STACK_LIMIT, "{name}: {depth}");
    }
}
