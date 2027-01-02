//! The `keystore + policy + FsParams` entry points, which replaced the
//! `&Ext`-shaped builders when fscrypt moved out of `fs-ext`.
//!
//! Each round-trip test decrypts the same buffer twice — once through
//! the builder, once through the primitive it is supposed to assemble
//! (`kdf_*` for the key, `IvDerivation` for the IV, `data_unit_size` for
//! the chunking) — and demands the bytes agree. That pins key
//! selection, IV selection, and data-unit size together without needing
//! an encryptor: any wrong wire in the builder changes the output.

use linux_fscrypt::{
    ContentCipher, FSCRYPT_MODE_ADIANTUM, FSCRYPT_MODE_AES_256_CTS, FSCRYPT_MODE_AES_256_XTS,
    FSCRYPT_POLICY_FLAG_DIRECT_KEY, FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64, FilenameCipher, FsParams,
    FscryptError, FscryptKeyDescriptor, FscryptKeyIdentifier, FscryptKeystore, FscryptMasterKey,
    FscryptPolicy, FscryptPolicyKind, IvDerivation, build_content_cipher, build_filename_cipher,
    data_unit_size, derive_dirhash_key, dirhash_key, kdf, mode_keysize,
};

const BLOCK_SIZE: u32 = 4096;
const FS_UUID: [u8; 16] = [0x55; 16];
const NONCE: [u8; 16] = [0xBB; 16];
const INODE: u32 = 12;

fn params() -> FsParams {
    FsParams {
        block_size: BLOCK_SIZE,
        uuid: FS_UUID,
        has_stable_inodes: true,
    }
}

fn master_key() -> FscryptMasterKey {
    FscryptMasterKey::from_array([0x11; 64])
}

fn v2_policy(flags: u8, id: FscryptKeyIdentifier) -> FscryptPolicy {
    FscryptPolicy {
        kind: FscryptPolicyKind::V2,
        contents_mode: FSCRYPT_MODE_AES_256_XTS,
        filenames_mode: FSCRYPT_MODE_AES_256_CTS,
        flags,
        log2_data_unit_size: 0,
        key_descriptor: None,
        key_identifier: Some(id),
        nonce: NONCE,
    }
}

/// A recognisable, non-repeating buffer: XTS and CBC both diffuse, so
/// two ciphers differing in key or IV cannot agree on its plaintext.
fn sample_block() -> Vec<u8> {
    (0..BLOCK_SIZE).map(|i| (i % 251) as u8).collect()
}

fn decrypted(cipher: &ContentCipher, block_index: u128) -> Vec<u8> {
    let mut buf = sample_block();
    cipher
        .decrypt_block(&mut buf, block_index)
        .expect("block length matches the data-unit size");
    buf
}

fn decrypted_name(cipher: &FilenameCipher) -> Vec<u8> {
    // 32 bytes exercises the CS3 last-two-block swap rather than the
    // degenerate single-block path.
    let ct: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    cipher.decrypt_name(&ct).expect("32-byte CS3 ciphertext")
}

#[test]
fn content_cipher_for_default_v2_policy_uses_per_file_key_and_block_index_iv() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let policy = v2_policy(0x02, id);

    let built = build_content_cipher(&keys, &policy, INODE, &params()).expect("policy supported");

    let key_size = mode_keysize(policy.contents_mode).expect("XTS is a known mode");
    let mut expected_key = vec![0; key_size];
    let context = kdf::v2::ctx::PER_FILE_ENC_KEY;
    kdf::v2::derive(&master_key(), context, &NONCE, &mut expected_key);
    let expected = ContentCipher::with_iv(
        &policy,
        &expected_key,
        IvDerivation::PerFileBlockIndex,
        BLOCK_SIZE as usize,
    )
    .expect("hand-built cipher");

    assert_eq!(decrypted(&built, 7), decrypted(&expected, 7));
}

#[test]
fn content_cipher_for_v1_policy_uses_the_v1_kdf() {
    let descriptor = FscryptKeyDescriptor([0xAA; 8]);
    let mut keys = FscryptKeystore::default();
    keys.add_v1(descriptor, master_key()).expect("memory");
    let policy = FscryptPolicy {
        kind: FscryptPolicyKind::V1,
        contents_mode: FSCRYPT_MODE_AES_256_XTS,
        filenames_mode: FSCRYPT_MODE_AES_256_CTS,
        flags: 0x02,
        log2_data_unit_size: 0,
        key_descriptor: Some(descriptor),
        key_identifier: None,
        nonce: NONCE,
    };

    let built = build_content_cipher(&keys, &policy, INODE, &params()).expect("policy supported");

    let key_size = mode_keysize(policy.contents_mode).expect("XTS is a known mode");
    let mut expected_key = vec![0; key_size];
    kdf::v1::derive(&master_key(), &NONCE, &mut expected_key).expect("64-byte v1 key");
    let expected = ContentCipher::with_iv(
        &policy,
        &expected_key,
        IvDerivation::PerFileBlockIndex,
        BLOCK_SIZE as usize,
    )
    .expect("hand-built cipher");

    assert_eq!(decrypted(&built, 3), decrypted(&expected, 3));
}

#[test]
fn content_cipher_for_iv_ino_lblk_64_mixes_the_uuid_and_the_inode() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let policy = v2_policy(0x02 | FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64, id);

    let built = build_content_cipher(&keys, &policy, INODE, &params()).expect("policy supported");

    let key_size = mode_keysize(policy.contents_mode).expect("XTS is a known mode");
    let mut expected_key = vec![0; key_size];
    kdf::v2::derive_iv_ino_lblk_64_key(
        &master_key(),
        policy.contents_mode,
        &FS_UUID,
        &mut expected_key,
    );
    let expected = ContentCipher::with_iv(
        &policy,
        &expected_key,
        IvDerivation::InoLblk64 {
            inode_number: INODE,
        },
        BLOCK_SIZE as usize,
    )
    .expect("hand-built cipher");

    assert_eq!(decrypted(&built, 5), decrypted(&expected, 5));

    // The inode really does reach the IV: another inode under the same
    // per-mode key must decrypt the same bytes differently.
    let other = build_content_cipher(&keys, &policy, INODE + 1, &params()).expect("supported");
    assert_ne!(decrypted(&built, 5), decrypted(&other, 5));
}

#[test]
fn content_cipher_honours_sub_block_data_units() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let mut policy = v2_policy(0x02, id);
    policy.log2_data_unit_size = 9; // 512 B units inside a 4 KiB block

    assert_eq!(data_unit_size(&policy, BLOCK_SIZE), 512);

    let built = build_content_cipher(&keys, &policy, INODE, &params()).expect("DUS=512 supported");

    let key_size = mode_keysize(policy.contents_mode).expect("XTS is a known mode");
    let mut key = vec![0; key_size];
    let context = kdf::v2::ctx::PER_FILE_ENC_KEY;
    kdf::v2::derive(&master_key(), context, &NONCE, &mut key);
    let per_unit =
        ContentCipher::with_iv(&policy, &key, IvDerivation::PerFileBlockIndex, 512).expect("512");
    let per_block =
        ContentCipher::with_iv(&policy, &key, IvDerivation::PerFileBlockIndex, 4096).expect("4096");

    assert_eq!(decrypted(&built, 2), decrypted(&per_unit, 2));
    assert_ne!(decrypted(&built, 2), decrypted(&per_block, 2));
}

#[test]
fn filename_cipher_for_direct_key_adiantum_uses_the_per_mode_key_and_nonce_iv() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let mut policy = v2_policy(0x02 | FSCRYPT_POLICY_FLAG_DIRECT_KEY, id);
    policy.contents_mode = FSCRYPT_MODE_ADIANTUM;
    policy.filenames_mode = FSCRYPT_MODE_ADIANTUM;

    let built = build_filename_cipher(&keys, &policy, INODE, &params()).expect("v2 + Adiantum");

    let key_size = mode_keysize(policy.filenames_mode).expect("Adiantum is a known mode");
    let mut expected_key = vec![0; key_size];
    kdf::v2::derive_direct_key(&master_key(), policy.filenames_mode, &mut expected_key);
    let expected = FilenameCipher::new(
        &policy,
        &expected_key,
        IvDerivation::DirectKey { nonce: NONCE },
    )
    .expect("hand-built cipher");

    assert_eq!(decrypted_name(&built), decrypted_name(&expected));
}

#[test]
fn missing_key_names_the_identifier_in_hex() {
    let keys = FscryptKeystore::default();
    let policy = v2_policy(0x02, FscryptKeyIdentifier([0xAB; 16]));

    let Err(err) = build_content_cipher(&keys, &policy, INODE, &params()) else {
        panic!("an empty keystore cannot build a cipher");
    };
    match err {
        FscryptError::MissingKey {
            inode,
            policy_kind,
            key_ref,
        } => {
            assert_eq!(inode, INODE);
            assert_eq!(policy_kind, "V2");
            assert_eq!(key_ref, "ab".repeat(16));
        }
        other => panic!("expected MissingKey, got {other:?}"),
    }
}

#[test]
fn iv_ino_lblk_is_rejected_without_stable_inodes() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let policy = v2_policy(0x02 | FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64, id);
    let unstable = FsParams {
        has_stable_inodes: false,
        ..params()
    };

    let Err(err) = build_content_cipher(&keys, &policy, INODE, &unstable) else {
        panic!("IV_INO_LBLK_64 without stable inodes must fail closed");
    };
    assert!(
        matches!(err, FscryptError::UnsupportedMode { inode, .. } if inode == INODE),
        "expected UnsupportedMode, got {err:?}"
    );
}

#[test]
fn dirhash_key_matches_the_direct_derivation_and_degrades_without_a_key() {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    let policy = v2_policy(0x02, id);

    let got = dirhash_key(&keys, &policy, INODE, &params()).expect("v2 policy");
    assert_eq!(got, Some(derive_dirhash_key(&master_key(), &NONCE)));

    // No key registered: a fallback signal, not an error — the caller
    // scans the directory sequentially instead.
    let empty = FscryptKeystore::default();
    assert_eq!(
        dirhash_key(&empty, &policy, INODE, &params()).expect("v2 policy"),
        None
    );
}

#[test]
fn dirhash_key_rejects_v1_policies() {
    let descriptor = FscryptKeyDescriptor([0xAA; 8]);
    let mut keys = FscryptKeystore::default();
    keys.add_v1(descriptor, master_key()).expect("memory");
    let policy = FscryptPolicy {
        kind: FscryptPolicyKind::V1,
        contents_mode: FSCRYPT_MODE_AES_256_XTS,
        filenames_mode: FSCRYPT_MODE_AES_256_CTS,
        flags: 0x02,
        log2_data_unit_size: 0,
        key_descriptor: Some(descriptor),
        key_identifier: None,
        nonce: NONCE,
    };

    let err = dirhash_key(&keys, &policy, INODE, &params()).unwrap_err();
    assert!(
        matches!(err, FscryptError::InvalidPolicy { inode, .. } if inode == INODE),
        "expected InvalidPolicy, got {err:?}"
    );
}

/// Names that Linux 6.12 encrypted on F2FS. Each has 195 letters, and the padding
/// leaves a last block that is not complete: 196 bytes with a padding of 4, and 200
/// bytes with a padding of 8.
#[test]
fn a_linux_name_whose_last_block_is_not_complete() {
    let bytes = |text: &str| -> Vec<u8> {
        let digits = (0..text.len()).step_by(2).map(|at| &text[at..at + 2]);
        let digits = digits.map(|pair| u8::from_str_radix(pair, 16).expect("a byte"));
        digits.collect()
    };
    let key = || {
        FscryptMasterKey::from_array(std::array::from_fn(|at| {
            u8::try_from(at).expect("below 64")
        }))
    };
    let mut keys = FscryptKeystore::default();
    keys.add_v2(key()).expect("memory");
    let descriptor = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    keys.add_v1(FscryptKeyDescriptor(descriptor), key())
        .expect("memory");
    for (context, name, length) in [
        (
            "02050600000000008699c2c53707405da5aba5ae4d8583c0f05ec5f4a5f81751150dfacf6dea8b5c",
            concat!(
                "56339bd6d9b7b673f1a49eef342a950720e4761bf607fcf8d3eddcb7aecae52d8776a562e791f577",
                "0c02747281912856947c15be2f9a7f28b6adf2f99aa71ccc25296748be719c99db8c43c8041b0734",
                "f287bcbc58fd026db8bd1a6559bdead65dcbe15fa6bbcd242a36c637f822874e2a7e1778002d3f0a",
                "4f6531583a025bf83669a03c2e7cc62023918dc58c6f7222f6d842599194336d739e8c35aed17d64",
                "55405ccdf900d421dc67ad7118ce743f52f33ce162e38e40a8d4e17f89d494e258437290",
            ),
            196,
        ),
        (
            "010104010123456789abcdefaa7cc954be9d9029a707a17745bfeec3",
            concat!(
                "8b2fe4a1e9835c1e47a19b1ff76b6a762b24369c753864595eff144e80c4c8200376af34ae132070",
                "cf5fd7b59a0097dabbf3ccc744f5088eae930bea0cbf2140be0646300ebc932c721f03baba7d6ec4",
                "964dae22f5a062f74738de11dd5b0d9d57d7815551abdd505920284145ccc8ab4f3a6261ce7a8004",
                "8a4b3f7ea45ef02983b796d3a0fb4f5d44e003d4714042346166b00f8199b6f28a21a11cd5c27763",
                "30c079cdb54df85fbc27283c3acda78469fdbcbe487fc50d4c398fd4375ab0b74fd3b78e6f2f464c",
            ),
            200,
        ),
    ] {
        let policy = linux_fscrypt::parse_context(&bytes(context), INODE).expect("a policy");
        let cipher = build_filename_cipher(&keys, &policy, INODE, &params()).expect("a key");
        let name = bytes(name);
        assert_eq!(name.len(), length);
        assert_eq!(cipher.decrypt_name(&name).expect("a name"), [b'n'; 195]);
    }
}
