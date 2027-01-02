//! The one place a master key becomes a per-object key and an IV.
//!
//! Contents and filenames follow the same three-branch derivation and
//! differ only in which mode byte they feed it, so both cipher builders
//! call [`derive_file_key`] and pass `policy.contents_mode` or
//! `policy.filenames_mode`. Callers must have run
//! [`crate::policy::validate_supported`] first — the `expect`s below
//! rest on the guarantees it establishes.

use core::fmt;

use fsmnt_parser_core::memory::try_format;

use crate::error::{FscryptError, Result};
use crate::keystore::FscryptKeystore;
use crate::params::FsParams;
use crate::policy::{
    FSCRYPT_POLICY_FLAG_DIRECT_KEY, FSCRYPT_POLICY_FLAG_IV_INO_LBLK_32,
    FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64,
};
use crate::types::{
    FSCRYPT_MAX_KEY_SIZE, FscryptMasterKey, FscryptPolicy, FscryptPolicyKind, IvDerivation,
    mode_keysize,
};
use crate::{dirhash, kdf};

/// Derive the key and IV strategy for one object under `policy`. The key is
/// the start of `output`.
///
/// `mode` is the policy's `contents_mode` or `filenames_mode` — the
/// derivation is otherwise identical, matching the kernel, which runs
/// both through the same `fscrypt_setup_v1_file_key` /
/// `fscrypt_setup_v2_file_key` paths.
///
/// `inode_number` anchors the object: for `IV_INO_LBLK_*` it feeds the
/// IV, and everywhere else it is error context only.
pub(crate) fn derive_file_key<'o>(
    keys: &FscryptKeystore,
    policy: &FscryptPolicy,
    inode_number: u32,
    params: &FsParams,
    mode: u8,
    output: &'o mut [u8; FSCRYPT_MAX_KEY_SIZE],
) -> Result<(&'o [u8], IvDerivation)> {
    // `validate_supported` rejects any mode outside SUPPORTED_PAIRS, so
    // `mode_keysize` is guaranteed to answer here. The length check on
    // the derived key happens in the cipher constructor.
    let key_size = mode_keysize(mode).expect("validate_supported guarantees a known mode");
    let output = &mut output[..key_size];

    if policy.kind == FscryptPolicyKind::V1 {
        let descriptor = policy.key_descriptor.expect("v1 policy carries descriptor");
        let key = keys
            .get_v1(descriptor)
            .ok_or_else(|| missing_key(inode_number, policy, &descriptor.0))?;
        kdf::v1::derive(key, &policy.nonce, output)?;
        return Ok((output, IvDerivation::PerFileBlockIndex));
    }

    let id = policy.key_identifier.expect("v2 policy carries identifier");
    let key: &FscryptMasterKey = keys
        .get_v2(&id)?
        .ok_or_else(|| missing_key(inode_number, policy, &id.0))?;
    // `validate_supported` allows at most one of these flags, and none of
    // them on a v1 policy.
    let iv = if policy.flags & FSCRYPT_POLICY_FLAG_DIRECT_KEY != 0 {
        // `validate_supported` has restricted DIRECT_KEY to v2 +
        // (Adiantum, Adiantum). Mirror kernel
        // `setup_per_mode_enc_key(HKDF_CONTEXT_DIRECT_KEY,
        // include_fs_uuid=false)`: HKDF info = [mode_num] only, no FS
        // UUID. The per-file nonce enters via the IV
        // (`fscrypt_generate_iv` writes ci_nonce into bytes 8..24),
        // not the key derivation.
        kdf::v2::derive_direct_key(key, mode, output);
        IvDerivation::DirectKey {
            nonce: policy.nonce,
        }
    } else if policy.flags & FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64 != 0 {
        // A per-mode-per-FS key whose HKDF info is `mode_num || fs_uuid`.
        kdf::v2::derive_iv_ino_lblk_64_key(key, mode, &params.uuid, output);
        IvDerivation::InoLblk64 { inode_number }
    } else if policy.flags & FSCRYPT_POLICY_FLAG_IV_INO_LBLK_32 != 0 {
        kdf::v2::derive_iv_ino_lblk_32_key(key, mode, &params.uuid, output);
        let hash_key = kdf::v2::derive_inode_hash_key(key);
        IvDerivation::InoLblk32 {
            hashed_ino: dirhash::inode_hash_low32(&hash_key, inode_number),
        }
    } else {
        kdf::v2::derive(key, kdf::v2::ctx::PER_FILE_ENC_KEY, &policy.nonce, output);
        IvDerivation::PerFileBlockIndex
    };
    Ok((output, iv))
}

/// Build the "no key registered" error for a descriptor or identifier.
fn missing_key(inode: u32, policy: &FscryptPolicy, key_ref: &[u8]) -> FscryptError {
    let texts = try_format(format_args!("{:?}", policy.kind))
        .and_then(|kind| Ok((kind, try_format(format_args!("{}", Hex(key_ref)))?)));
    match texts {
        Ok((policy_kind, key_ref)) => FscryptError::MissingKey {
            inode,
            policy_kind,
            key_ref,
        },
        Err(error) => error.into(),
    }
}

/// Lowercase hex, the form every `key_ref` in this crate's errors takes.
pub(crate) struct Hex<'a>(pub(crate) &'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
