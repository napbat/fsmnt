//! Damaged volumes, a small stack, and no memory.

use fs_exfat::ExFatError;
use fsmnt_testkit::{Cursor, Random, fail_each_allocation, stack_depth};

use super::{image, mount, read};

/// The most stack that an operation may use. A build without optimization needs several
/// times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    24 * 1024
} else {
    4 * 1024
};

/// The sectors of a volume with metadata, which a wrong value can lead anywhere.
fn metadata(image: &[u8]) -> Vec<usize> {
    let sectors = image.chunks(512).enumerate();
    sectors
        .filter(|(_, sector)| sector.iter().any(|byte| *byte != 0) && !sector.is_ascii())
        .map(|(index, _)| index * 512)
        .collect()
}

#[test]
fn a_damaged_volume_has_a_limit() {
    for name in ["exfat", "exfat-512"] {
        let original = image(name);
        let sectors = metadata(&original);
        let mut random = Random::new(7);
        let mut opened = 0;
        for _ in 0..60 {
            let mut image = original.clone();
            for _ in 0..=random.below(60) {
                let place = sectors[random.below(sectors.len())] + random.below(128) * 4;
                let value = match random.below(4) {
                    0 => 0,
                    1 => u32::MAX,
                    2 => u32::try_from(random.below(20_000)).expect("a small number"),
                    _ => 1 << random.below(32),
                };
                image[place..place + 4].copy_from_slice(&value.to_le_bytes());
            }
            let mut image = Cursor::new(image);
            // Much of the damage is not in the directories, and the volume does not open.
            let volume = mount(&mut image).or_else(|_| mount(&mut Cursor::new(original.clone())));
            let volume = volume.expect("a volume without damage");
            // A wrong size of the volume leads to an error of the image.
            let Ok(files) = volume.deleted_files(&mut image, &mut |_, _| true) else {
                continue;
            };
            opened += 1;
            assert!(files.len() < 20_000, "{}", files.len());
            for file in files {
                // A wrong place is an error.
                drop(read(&volume, &mut image, file.offset));
            }
        }
        assert!(opened > 30, "{name}: {opened}");
    }
}

#[test]
fn the_caller_can_stop() {
    let mut image = Cursor::new(image("exfat-full"));
    let volume = mount(&mut image).expect("a volume");
    let found = volume.deleted_files(&mut image, &mut |done, _| done < 2);
    assert!(matches!(found, Err(ExFatError::Cancelled)), "{found:?}");
}

#[test]
fn no_memory_is_an_error() {
    let mut image = Cursor::new(image("exfat-full"));
    let volume = mount(&mut image).expect("a volume");
    let count = fail_each_allocation(
        || image.clone(),
        |mut image| volume.deleted_files(&mut image, &mut |_, _| true),
        |error| matches!(error, ExFatError::OutOfMemory),
    );
    assert!(count > 50, "{count}");
}

#[test]
fn the_stack_is_small() {
    let mut image = Cursor::new(image("exfat"));
    let volume = mount(&mut image).expect("a volume");
    let ((), empty) = stack_depth(|| ());
    let (found, depth) = stack_depth(|| volume.deleted_files(&mut image, &mut |_, _| true));
    let file = found.expect("the deleted files").pop().expect("a file");
    assert!(depth - empty < STACK_LIMIT, "{}", depth - empty);
    let (opened, depth) = stack_depth(|| volume.open_deleted(&mut image, file.offset));
    opened.expect("the file");
    assert!(depth - empty < STACK_LIMIT, "{}", depth - empty);
}
