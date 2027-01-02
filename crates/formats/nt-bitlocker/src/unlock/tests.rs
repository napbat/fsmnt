use alloc::vec;

use super::*;

#[test]
fn build_cipher_with_algo_prefix() {
    let mut fvek = Vec::with_capacity(34);
    fvek.extend_from_slice(&0x8004u16.to_le_bytes());
    fvek.extend_from_slice(&[0x42u8; 32]);
    let dec = build_cipher(EncryptionMethod::Aes128Xts, &fvek);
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
