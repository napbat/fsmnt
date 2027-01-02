use alloc::vec;

use super::*;
use crate::EncryptionMethod;
use crate::io::Cursor;
use fsmnt_testkit::bitlocker;

mod writes;

/// Makes an encrypted volume of these sectors.
fn make_test_volume(sectors: &[&[u8; 512]]) -> UnlockedVolume<Cursor<Vec<u8>>> {
    make_partial_volume(sectors, sectors.len())
}

fn read<const LENGTH: usize>(
    volume: &UnlockedVolume<Cursor<Vec<u8>>>,
    offset: u64,
) -> [u8; LENGTH] {
    let mut bytes = [0; LENGTH];
    volume.read_exact_at(offset, &mut bytes).unwrap();
    bytes
}

#[test]
fn a_read_can_start_and_end_inside_a_sector() {
    let sectors: Vec<[u8; 512]> = (0..20).map(|number| [number; 512]).collect();
    let volume = make_test_volume(&sectors.iter().collect::<Vec<_>>());
    let plain = sectors.as_flattened();
    for start in [0, 1, 511, 512, 513, 4095, 4096, 4097, 9000] {
        for length in [1, 16, 511, 512, 513, 1024, 1240] {
            let mut bytes = vec![0; length];
            let count = volume.read_at(start as u64, &mut bytes).unwrap();
            assert_eq!(count, length, "{start}+{length}");
            assert_eq!(bytes, plain[start..start + length], "{start}+{length}");
        }
    }
}

#[test]
fn a_read_stops_at_the_end_of_the_volume() {
    let volume = make_test_volume(&[&[0xEE; 512]]);
    assert_eq!(volume.size().unwrap(), 512);
    let mut bytes = [0; 32];
    assert_eq!(volume.read_at(496, &mut bytes).unwrap(), 16);
    assert_eq!(bytes[..16], [0xEE; 16]);
    assert_eq!(volume.read_at(512, &mut bytes).unwrap(), 0);
    assert_eq!(volume.read_at(u64::MAX, &mut bytes).unwrap(), 0);
}

#[test]
fn threads_read_the_volume_at_the_same_time() {
    let sectors: Vec<[u8; 512]> = (0..64).map(|number| [number; 512]).collect();
    let volume = make_test_volume(&sectors.iter().collect::<Vec<_>>());
    std::thread::scope(|scope| {
        for first in 0..8_u8 {
            let volume = &volume;
            scope.spawn(move || {
                for number in (first..64).step_by(8) {
                    let bytes: [u8; 100] = read(volume, u64::from(number) * 512 + 7);
                    assert_eq!(bytes, [number; 100]);
                }
            });
        }
    });
}

/// Does the same, but only the first `encrypted` sectors are encrypted.
fn make_partial_volume(
    sectors: &[&[u8; 512]],
    encrypted: usize,
) -> UnlockedVolume<Cursor<Vec<u8>>> {
    let method = EncryptionMethod::Aes128Xts;
    let cipher = SectorCipher::new(method, &[0x42; 32]).unwrap();
    let mut disk = Vec::new();
    for (number, sector) in sectors.iter().enumerate() {
        let mut sector = **sector;
        if number < encrypted {
            cipher.encrypt(number as u64, &mut sector);
        }
        disk.extend_from_slice(&sector);
    }
    let metadata =
        BitLockerMetadata::new_for_test(method, encrypted as u64 * 512, 512, sectors.len() as u64);
    UnlockedVolume::new(Cursor::new(disk), metadata, cipher)
}

#[test]
fn sectors_after_the_encrypted_size_are_plaintext() {
    let volume = make_partial_volume(&[&[0x11; 512], &[0x22; 512], &[0x33; 512], &[0x44; 512]], 2);
    assert_eq!(read(&volume, 1024), [0x33; 512]);
    assert_eq!(read(&volume, 1536), [0x44; 512]);
    // Across the border, through whole sectors and through parts of them.
    let whole: [u8; 2048] = read(&volume, 0);
    assert_eq!(whole[1023..1025], [0x22, 0x33]);
    let part: [u8; 512] = read(&volume, 512 + 256);
    assert_eq!(part[..256], [0x22; 256]);
    assert_eq!(part[256..], [0x33; 256]);
}

#[test]
fn an_encrypted_size_that_ends_inside_a_sector_reads_whole_sectors() {
    let mut volume = make_test_volume(&[&[0xAA; 512], &[0xBB; 512]]);
    let metadata = BitLockerMetadata::new_for_test(EncryptionMethod::Aes128Xts, 1024 + 100, 512, 2);
    volume = UnlockedVolume::new(volume.reader, metadata, volume.cipher);
    assert_eq!(volume.size().unwrap(), 1024);
    let bytes: [u8; 1024] = read(&volume, 0);
    assert_eq!(bytes[1023], 0xBB);
}

#[test]
fn a_read_without_memory_is_an_error() {
    let allocations = fsmnt_testkit::fail_each_allocation(
        || make_test_volume(&[&[1; 512], &[2; 512], &[3; 512]]),
        |volume| {
            let mut bytes = [0; 1000];
            volume.read_exact_at(100, &mut bytes)?;
            volume.read_exact_at(10, &mut bytes)
        },
        fsmnt_testkit::is_out_of_memory,
    );
    // The block for the partial sectors. The second read uses it again.
    assert_eq!(allocations, 1);
}

#[test]
fn a_read_needs_a_small_stack() {
    let volume = make_test_volume(&[&[1; 512]; 16]);
    let mut bytes = [0; 5000];
    let (result, depth) = fsmnt_testkit::stack_depth(|| volume.read_exact_at(100, &mut bytes));
    result.unwrap();
    let limit = if cfg!(debug_assertions) { 32 } else { 4 } * 1024;
    assert!(depth < limit, "{depth}");
}

#[test]
fn the_areas_of_the_metadata_are_zeros() {
    let plain = vec![0xC3_u8; 512 * 1024];
    let places = [0x1_0000, 0x2_0000, 0x6_0000, 0x4_0000];
    let volume = writes::unlock(bitlocker::encrypt_around(&plain, places));
    let mut read = vec![1; plain.len()];
    volume.read_exact_at(0, &mut read).unwrap();
    for (offset, byte) in read.iter().enumerate() {
        let is_hidden =
            matches!(offset, 0x1_0000..0x3_0000 | 0x4_0000..0x4_2000 | 0x6_0000..0x7_0000);
        assert_eq!(*byte, if is_hidden { 0 } else { 0xC3 }, "{offset:#x}");
    }
    // A part of a sector on each side of a border.
    let mut border = [1; 20];
    volume.read_exact_at(0x3_0000 - 10, &mut border).unwrap();
    assert_eq!(border, [[0; 10], [0xC3; 10]].as_flattened());
}
