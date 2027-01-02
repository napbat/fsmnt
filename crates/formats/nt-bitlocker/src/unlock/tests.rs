use alloc::vec;

use super::*;
use crate::io::Cursor;

#[test]
fn build_decryptor_aes128_xts() {
    let fvek = vec![0x42u8; 32];
    let dec = build_decryptor(EncryptionMethod::Aes128Xts, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_aes256_xts() {
    let fvek = vec![0x42u8; 64];
    let dec = build_decryptor(EncryptionMethod::Aes256Xts, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_aes128_cbc() {
    let fvek = vec![0x42u8; 16];
    let dec = build_decryptor(EncryptionMethod::Aes128Cbc, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_aes256_cbc() {
    let fvek = vec![0x42u8; 32];
    let dec = build_decryptor(EncryptionMethod::Aes256Cbc, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_diffuser_128() {
    let fvek = vec![0x42u8; 64];
    let dec = build_decryptor(EncryptionMethod::Aes128CbcDiffuser, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_diffuser_256() {
    let fvek = vec![0x42u8; 64];
    let dec = build_decryptor(EncryptionMethod::Aes256CbcDiffuser, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn build_decryptor_fvek_too_short() {
    let fvek = vec![0x42u8; 8];
    let err = build_decryptor(EncryptionMethod::Aes256Xts, &fvek).unwrap_err();
    assert!(matches!(err, BitLockerError::SectorLayoutError { .. }));
}

#[test]
fn build_decryptor_with_algo_prefix() {
    let mut fvek = Vec::with_capacity(34);
    fvek.extend_from_slice(&0x8004u16.to_le_bytes());
    fvek.extend_from_slice(&[0x42u8; 32]);
    let dec = build_decryptor(EncryptionMethod::Aes128Xts, &fvek);
    assert!(dec.is_ok());
}

#[test]
fn fvek_algo_prefix_known_ids() {
    use zerocopy::IntoBytes;
    let make = |id: u16| {
        let bytes = id.to_le_bytes();
        FvekAlgoPrefix::read_from_bytes(bytes.as_bytes())
            .unwrap()
            .is_known()
    };
    assert!(make(0x8000));
    assert!(make(0x8005));
    assert!(!make(0x1234));
}

fn make_test_volume(plaintext_sectors: &[&[u8; 512]]) -> UnlockedVolume<Cursor<Vec<u8>>> {
    use aes::cipher::KeyInit;
    let key = [0x42u8; 32];

    let mut disk = Vec::new();
    for (i, sector) in plaintext_sectors.iter().enumerate() {
        let tweak = AesXtsDecryptor::sector_tweak(
            u64::try_from(i).expect("the test sector index fits in u64"),
        );
        let cipher1 = aes::Aes128::new(key[..16].into());
        let cipher2 = aes::Aes128::new(key[16..32].into());
        let xts = xts_mode::Xts128::<aes::Aes128>::new(cipher1, cipher2);
        let mut encrypted = **sector;
        xts.encrypt_sector(&mut encrypted, tweak);
        disk.extend_from_slice(&encrypted);
    }

    let total_sectors =
        u64::try_from(plaintext_sectors.len()).expect("the test sector count fits in u64");
    let metadata = BitLockerMetadata::new_for_test(
        EncryptionMethod::Aes128Xts,
        u64::try_from(disk.len()).expect("the test disk length fits in u64"),
        512,
        total_sectors,
    );

    UnlockedVolume {
        reader: Cursor::new(disk),
        metadata,
        decryptor: Decryptor::Xts(AesXtsDecryptor::new(key.to_vec()).unwrap()),
        sector_size: 512,
        blocks: Spare::new(),
    }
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

/// Build a volume where only the first `encrypted_sectors` sectors are
/// encrypted; remaining sectors are stored as raw plaintext on disk.
fn make_partial_volume(
    plaintext_sectors: &[&[u8; 512]],
    encrypted_sectors: usize,
) -> UnlockedVolume<Cursor<Vec<u8>>> {
    use aes::cipher::KeyInit;
    let key = [0x42u8; 32];

    let mut disk = Vec::new();
    for (i, sector) in plaintext_sectors.iter().enumerate() {
        if i < encrypted_sectors {
            let tweak = AesXtsDecryptor::sector_tweak(
                u64::try_from(i).expect("the test sector index fits in u64"),
            );
            let cipher1 = aes::Aes128::new(key[..16].into());
            let cipher2 = aes::Aes128::new(key[16..32].into());
            let xts = xts_mode::Xts128::<aes::Aes128>::new(cipher1, cipher2);
            let mut encrypted = **sector;
            xts.encrypt_sector(&mut encrypted, tweak);
            disk.extend_from_slice(&encrypted);
        } else {
            // Stored as plaintext (not encrypted on disk)
            disk.extend_from_slice(*sector);
        }
    }

    let total_sectors =
        u64::try_from(plaintext_sectors.len()).expect("the test sector count fits in u64");
    let encrypted_volume_size = u64::try_from(encrypted_sectors)
        .expect("the encrypted test sector count fits in u64")
        * 512;
    let metadata = BitLockerMetadata::new_for_test(
        EncryptionMethod::Aes128Xts,
        encrypted_volume_size,
        512,
        total_sectors,
    );

    UnlockedVolume {
        reader: Cursor::new(disk),
        metadata,
        decryptor: Decryptor::Xts(AesXtsDecryptor::new(key.to_vec()).unwrap()),
        sector_size: 512,
        blocks: Spare::new(),
    }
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
    volume.metadata =
        BitLockerMetadata::new_for_test(EncryptionMethod::Aes128Xts, 1024 + 100, 512, 2);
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
fn a_clear_key_opens_a_suspended_volume() {
    let plain: Vec<u8> = (0..64 * 512_u32).flat_map(u32::to_le_bytes).collect();
    let disk = fsmnt_testkit::bitlocker::encrypt(&plain);
    let locked = BitLockerVolume::open(disk).unwrap();
    let method = UnlockMethod::Credential(Credential::ClearKey);
    let volume = locked.unlock(&method).unwrap();
    assert_eq!(volume.size().unwrap(), plain.len() as u64);
    let mut read = vec![0; plain.len()];
    volume.read_exact_at(0, &mut read).unwrap();
    assert!(read == plain);
}

#[test]
fn an_unlock_without_memory_is_an_error() {
    let disk = fsmnt_testkit::bitlocker::encrypt(&vec![1; 64 * 512]);
    fsmnt_testkit::fail_each_allocation(
        || disk.clone(),
        |disk| {
            let locked = BitLockerVolume::open(disk)?;
            let method = UnlockMethod::Credential(Credential::ClearKey);
            locked.unlock(&method).map_err(|error| error.source)
        },
        |error| match error {
            BitLockerError::OutOfMemory => true,
            BitLockerError::Io(error) => fsmnt_testkit::is_out_of_memory(error),
            _ => false,
        },
    );
}

#[test]
fn an_open_and_an_unlock_need_a_small_stack() {
    let disk = fsmnt_testkit::bitlocker::encrypt(&vec![1; 64 * 512]);
    let limit = if cfg!(debug_assertions) { 96 } else { 6 } * 1024;
    let (locked, depth) = fsmnt_testkit::stack_depth(|| BitLockerVolume::open(disk));
    assert!(depth < limit, "open: {depth}");
    let locked = locked.unwrap();
    let method = UnlockMethod::Credential(Credential::ClearKey);
    let (unlocked, depth) = fsmnt_testkit::stack_depth(|| locked.unlock(&method).is_ok());
    assert!(depth < limit, "unlock: {depth}");
    assert!(unlocked);
}

#[test]
fn a_password_needs_a_small_stack() {
    let disk = fsmnt_testkit::bitlocker::encrypt(&vec![1; 64 * 512]);
    let locked = BitLockerVolume::open(disk).unwrap();
    let limit = if cfg!(debug_assertions) { 96 } else { 6 } * 1024;
    // The volume has no such protector, so this measures the hash of the password.
    let (hash, depth) = fsmnt_testkit::stack_depth(|| {
        let hash = crate::keys::password::hash_user_password("password");
        let key = stretch_key(&hash, &[1; 16], 2);
        unwrap_vmk_with_hash(locked.metadata(), &key, ProtectorType::Password).is_err()
    });
    assert!(hash);
    assert!(depth < limit, "{depth}");
}
