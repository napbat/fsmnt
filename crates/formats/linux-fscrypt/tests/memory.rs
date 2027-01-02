//! What a driver of a kernel needs: a small stack, no allocation on the path of a
//! read, and an error if there is no memory.

use fsmnt_testkit::{FailingAllocator, count_allocations, fail_each_allocation, stack_depth};
use linux_fscrypt::{
    FSCRYPT_MODE_ADIANTUM, FSCRYPT_MODE_AES_128_CBC, FSCRYPT_MODE_AES_128_CTS,
    FSCRYPT_MODE_AES_256_CTS, FSCRYPT_MODE_AES_256_HCTR2, FSCRYPT_MODE_AES_256_XTS,
    FSCRYPT_MODE_SM4_CTS, FSCRYPT_MODE_SM4_XTS, FsParams, FscryptError, FscryptKeyDescriptor,
    FscryptKeyIdentifier, FscryptKeyUnwrapError, FscryptKeyUnwrapper, FscryptKeystore,
    FscryptMasterKey, FscryptPolicy, FscryptPolicyKind, build_content_cipher,
    build_filename_cipher, encode_nokey_name,
};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that an operation may use. A build without optimization needs
/// several times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    64 * 1024
} else {
    6 * 1024
};

const PARAMS: FsParams = FsParams {
    block_size: 4096,
    uuid: [0x55; 16],
    has_stable_inodes: true,
};
const DESCRIPTOR: FscryptKeyDescriptor = FscryptKeyDescriptor([7; 8]);
/// The modes that the kernel allows together.
const MODES: [(u8, u8); 5] = [
    (FSCRYPT_MODE_AES_256_XTS, FSCRYPT_MODE_AES_256_CTS),
    (FSCRYPT_MODE_AES_256_XTS, FSCRYPT_MODE_AES_256_HCTR2),
    (FSCRYPT_MODE_AES_128_CBC, FSCRYPT_MODE_AES_128_CTS),
    (FSCRYPT_MODE_SM4_XTS, FSCRYPT_MODE_SM4_CTS),
    (FSCRYPT_MODE_ADIANTUM, FSCRYPT_MODE_ADIANTUM),
];

fn master_key() -> FscryptMasterKey {
    FscryptMasterKey::from_array([0x11; 64])
}

fn keys() -> (FscryptKeystore, FscryptKeyIdentifier) {
    let mut keys = FscryptKeystore::default();
    let id = keys.add_v2(master_key()).expect("memory");
    keys.add_v1(DESCRIPTOR, master_key()).expect("memory");
    (keys, id)
}

fn policies(id: FscryptKeyIdentifier) -> impl Iterator<Item = FscryptPolicy> {
    let v2 = MODES
        .into_iter()
        .map(move |(contents_mode, filenames_mode)| FscryptPolicy {
            kind: FscryptPolicyKind::V2,
            contents_mode,
            filenames_mode,
            flags: 2,
            log2_data_unit_size: 0,
            key_descriptor: None,
            key_identifier: Some(id),
            nonce: [0xBB; 16],
        });
    let v1 = FscryptPolicy {
        kind: FscryptPolicyKind::V1,
        contents_mode: FSCRYPT_MODE_AES_256_XTS,
        filenames_mode: FSCRYPT_MODE_AES_256_CTS,
        flags: 2,
        log2_data_unit_size: 0,
        key_descriptor: Some(DESCRIPTOR),
        key_identifier: None,
        nonce: [0xBB; 16],
    };
    v2.chain([v1])
}

fn is_out_of_memory(error: &FscryptError) -> bool {
    matches!(error, FscryptError::OutOfMemory(_))
}

#[test]
fn a_cipher_without_memory_is_an_error() {
    for policy in policies(keys().1) {
        let count = fail_each_allocation(
            || keys().0,
            |keys| {
                let content = build_content_cipher(&keys, &policy, 12, &PARAMS)?;
                content.decrypt_block(&mut [3; 4096], 5)?;
                let names = build_filename_cipher(&keys, &policy, 12, &PARAMS)?;
                names.decrypt_name(&[9; 40])
            },
            is_out_of_memory,
        );
        assert!(count >= 3, "{policy:?}: {count}");
    }
}

/// Gives back the blob, or refuses it.
struct Unwrapper;

impl FscryptKeyUnwrapper for Unwrapper {
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<FscryptMasterKey, FscryptKeyUnwrapError> {
        FscryptMasterKey::from_bytes(wrapped).map_err(|_| FscryptKeyUnwrapError {
            reason: String::new(),
        })
    }
}

#[test]
fn a_keystore_without_memory_is_an_error() {
    let id = keys().1;
    fail_each_allocation(
        || (vec![0x11; 64], Box::new(Unwrapper)),
        |(blob, unwrapper)| {
            let mut keys = FscryptKeystore::default();
            keys.add_v1(DESCRIPTOR, master_key())?;
            keys.add_v2(FscryptMasterKey::from_array([2; 64]))?;
            keys.add_v2_wrapped(id, blob, unwrapper)?;
            assert_eq!(keys.get_v2(&id)?, Some(&master_key()));
            Ok::<_, FscryptError>(())
        },
        is_out_of_memory,
    );
}

/// The text of these errors also needs memory. Without it, the error is another
/// one, but there is always one.
#[test]
fn an_error_without_memory_is_an_error() {
    let id = FscryptKeyIdentifier([9; 16]);
    let policy = policies(id).next().expect("a policy");
    for blob in [None, Some(vec![0; 64]), Some(Vec::new())] {
        fail_each_allocation(
            || {
                let mut keys = FscryptKeystore::default();
                if let Some(blob) = blob.clone() {
                    keys.add_v2_wrapped(id, blob, Box::new(Unwrapper))
                        .expect("memory");
                }
                keys
            },
            |keys| match build_content_cipher(&keys, &policy, 12, &PARAMS) {
                Err(FscryptError::MissingKey { .. } | FscryptError::KeyUnwrapFailed { .. }) => {
                    Ok(())
                }
                Err(error) => Err(error),
                Ok(_) => panic!("there is no such key"),
            },
            is_out_of_memory,
        );
    }
}

#[test]
fn a_name_without_a_key_and_memory_is_an_error() {
    let count = fail_each_allocation(|| (), |()| encode_nokey_name([1, 2], &[5; 200]), |_| true);
    assert_eq!(count, 1);
}

#[test]
fn a_decryption_needs_no_memory() {
    let (keys, id) = keys();
    let mut block = vec![3; 4096];
    let mut name = Vec::with_capacity(64);
    for policy in policies(id) {
        let content = build_content_cipher(&keys, &policy, 12, &PARAMS).expect("a cipher");
        let names = build_filename_cipher(&keys, &policy, 12, &PARAMS).expect("a cipher");
        let (result, count) = count_allocations(|| {
            content.decrypt_block(&mut block, 5)?;
            names.decrypt_name_into(&[9; 40], &mut name)
        });
        result.expect("a decryption");
        assert_eq!(count, 0, "{policy:?}");
    }
}

#[test]
fn the_stack_is_small() {
    let (keys, id) = keys();
    for policy in policies(id) {
        let (ciphers, build) = stack_depth(|| {
            let content = build_content_cipher(&keys, &policy, 12, &PARAMS)?;
            Ok::<_, FscryptError>((content, build_filename_cipher(&keys, &policy, 12, &PARAMS)?))
        });
        let (content, names) = ciphers.expect("the ciphers");
        let (mut block, mut name) = (vec![3; 4096], Vec::new());
        let (result, read) = stack_depth(|| {
            content.decrypt_block(&mut block, 5)?;
            names.decrypt_name_into(&[9; 40], &mut name)
        });
        result.expect("a decryption");
        let (modes, limit) = ((policy.contents_mode, policy.filenames_mode), STACK_LIMIT);
        println!("{modes:?}: {build} bytes to build, {read} bytes to read");
        assert!(build < limit && read < limit, "{modes:?}: {build}, {read}");
    }
}

#[test]
fn threads_can_share_the_ciphers() {
    fn shared<T: Send + Sync>() {}
    shared::<linux_fscrypt::ContentCipher>();
    shared::<linux_fscrypt::FilenameCipher>();
    shared::<FscryptKeystore>();
}
