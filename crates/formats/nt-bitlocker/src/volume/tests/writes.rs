//! Writes, and what they must not change.

use fsmnt_testkit::{SharedImage, count_allocations, stack_depth, stress};

use super::*;
use crate::io::WriteAt;
use crate::{BitLockerError, BitLockerVolume, Credential, UnlockMethod};

/// A volume of 1 MiB, and the metadata and the backup area in it.
const SIZE: usize = 1024 * 1024;
const PLACES: [usize; 4] = [0x2_0000, 0x5_0000, 0xA_0000, 0x8_0000];
/// The header, the metadata blocks with their space, and the backup area.
const BITLOCKER_AREAS: [Range<usize>; 5] = [
    0..0x2000,
    0x2_0000..0x3_0000,
    0x5_0000..0x6_0000,
    0xA_0000..0xB_0000,
    0x8_0000..0x8_2000,
];

pub(super) fn unlock<R: ReadAt>(disk: R) -> UnlockedVolume<R> {
    let Ok(locked) = BitLockerVolume::open(disk) else {
        panic!("the header and the metadata are valid");
    };
    let Ok(volume) = locked.unlock(&UnlockMethod::Credential(Credential::ClearKey)) else {
        panic!("the key is on the volume");
    };
    volume
}

fn pattern(seed: u32, length: usize) -> Vec<u8> {
    (seed.wrapping_mul(0x0100_0193) >> 1..)
        .flat_map(u32::to_le_bytes)
        .take(length)
        .collect()
}

fn disk() -> Vec<u8> {
    bitlocker::encrypt_around(&pattern(1, SIZE), PLACES)
}

fn bytes_of(source: &impl ReadAt) -> Vec<u8> {
    let mut bytes = vec![0; usize::try_from(source.size().unwrap()).unwrap()];
    source.read_exact_at(0, &mut bytes).unwrap();
    bytes
}

#[test]
fn writes_match_a_model_and_leave_the_metadata_as_it_is() {
    let before = disk();
    let image = SharedImage::new(before.clone());
    let volume = unlock(image.clone()).into_writable().unwrap();
    let mut model = bytes_of(&volume);
    let mut random = fsmnt_testkit::Random::new(7);
    for round in 0..400 {
        let start = random.below(SIZE / 512) * 512;
        let length = (1 + random.below(300)) * 512;
        let data = pattern(round, length);
        let end = (start + length).min(SIZE);
        let is_refused = BITLOCKER_AREAS[1..]
            .iter()
            .any(|area| start < area.end && area.start < end);
        let result = volume.write_at(start as u64, &data);
        if is_refused {
            result.unwrap_err();
        } else {
            assert_eq!(result.unwrap(), end - start);
            model[start..end].copy_from_slice(&data[..end - start]);
        }
    }
    volume.flush().unwrap();
    assert!(bytes_of(&volume) == model);
    assert!(bytes_of(&unlock(image.clone())) == model, "after an open");

    let after = bytes_of(&image);
    for area in &BITLOCKER_AREAS[..4] {
        assert!(after[area.clone()] == before[area.clone()], "{area:x?}");
    }
    // The start of the volume is in the backup area, and encrypted there.
    assert!(after[0x8_0000..0x8_2000] != before[0x8_0000..0x8_2000]);
    assert!(!after.windows(16).any(|bytes| *bytes == model[..16]));
}

#[test]
fn a_write_that_reaches_the_metadata_changes_nothing() {
    let before = disk();
    let image = SharedImage::new(before.clone());
    let volume = unlock(image.clone()).into_writable().unwrap();
    for area in &BITLOCKER_AREAS[1..] {
        for (start, length) in [(area.start - 4096, 4608), (area.end - 512, 1024)] {
            volume.write_at(start as u64, &vec![1; length]).unwrap_err();
        }
    }
    assert!(bytes_of(&image) == before);
}

#[test]
fn a_part_of_a_sector_is_an_error() {
    let volume = unlock(SharedImage::new(disk())).into_writable().unwrap();
    for (offset, length) in [(1, 512), (0, 511), (512, 700)] {
        volume.write_at(offset, &vec![1; length]).unwrap_err();
        volume.read_at(offset, &mut vec![1; length]).unwrap_err();
    }
    // The end of the volume is the end of a sector.
    let end = SIZE as u64;
    assert_eq!(volume.write_at(end - 512, &[1; 1024]).unwrap(), 512);
    assert_eq!(volume.write_at(end, &[1; 512]).unwrap(), 0);
}

#[test]
fn threads_write_at_the_same_time() {
    const SHARE: usize = 128 * 1024;
    let image = SharedImage::new(bitlocker::encrypt(&vec![0; 8 * SHARE]));
    let volume = unlock(image.clone()).into_writable().unwrap();
    stress(8, 40, |thread, random| {
        let length = (1 + random.below(160)) * 512;
        let start = thread * SHARE + random.below((SHARE - length) / 512 + 1) * 512;
        let data = pattern(u32::try_from(random.below(1000)).unwrap(), length);
        volume.write_all_at(start as u64, &data).unwrap();
        let mut read = vec![0; length];
        volume.read_exact_at(start as u64, &mut read).unwrap();
        assert!(read == data);
    });
    assert!(bytes_of(&unlock(image)) == bytes_of(&volume));
}

#[test]
fn a_write_needs_no_memory_and_a_small_stack() {
    let volume = unlock(SharedImage::new(disk())).into_writable().unwrap();
    let data = vec![7; 90 * 1024];
    let (result, count) = count_allocations(|| volume.write_all_at(0, &data));
    result.unwrap();
    assert_eq!(count, 0);
    let (result, depth) = stack_depth(|| volume.write_all_at(0, &data));
    result.unwrap();
    let limit = if cfg!(debug_assertions) { 32 } else { 4 } * 1024;
    assert!(depth < limit, "{depth}");
}

/// Changes each metadata block, and its checksum.
fn with_metadata(edit: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut disk = disk();
    for place in &PLACES[..3] {
        let block = &mut disk[*place..];
        let size = usize::from(u16::from_le_bytes([block[8], block[9]])) * 16;
        edit(&mut block[..size]);
        let sum = crc32fast::hash(&block[..size]);
        block[size + 4..size + 8].copy_from_slice(&sum.to_le_bytes());
    }
    disk
}

#[test]
fn an_unsafe_volume_only_opens_for_reads() {
    let mut without_identifier = disk();
    without_identifier[0xA0] ^= 1;
    let cases = [
        ("the current state", with_metadata(|block| block[12] = 2)),
        ("the next state", with_metadata(|block| block[14] = 1)),
        (
            "a part in clear text",
            with_metadata(|block| block[18] -= 1),
        ),
        ("other places", with_metadata(|block| block[33] ^= 2)),
        (
            "an area in another one",
            with_metadata(|block| {
                block[56..64].copy_from_slice(&0x2_1000_u64.to_le_bytes());
            }),
        ),
        ("no identifier", without_identifier),
    ];
    for (name, disk) in cases {
        let result = unlock(disk).into_writable();
        assert!(
            matches!(result, Err(BitLockerError::NotWritable { .. })),
            "{name}"
        );
    }
}

#[test]
fn a_volume_that_encrypts_on_write_does_not_open() {
    let mut disk = disk();
    disk[0xA0..0xB0].copy_from_slice(&[
        0x3B, 0x4D, 0xA8, 0x92, 0x80, 0xDD, 0x0E, 0x4D, 0x9E, 0x4E, 0xB1, 0xE3, 0x28, 0x4E, 0xAE,
        0xD8,
    ]);
    assert!(matches!(
        BitLockerVolume::open(disk),
        Err(BitLockerError::EncryptOnWrite)
    ));
}
