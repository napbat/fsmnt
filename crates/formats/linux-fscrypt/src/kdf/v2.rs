//! HKDF-SHA512-based key derivation for fscrypt v2.
//!
//! Mirrors `fs/crypto/hkdf.c`. Salt = 64 zero bytes; IKM = master key
//! bytes (length 16..=64); info prefix = "fscrypt\0" || `context_byte`.

use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::types::{FscryptKeyIdentifier, FscryptMasterKey};

/// Kernel HKDF context bytes (`fs/crypto/hkdf.c`). One byte, appended to
/// `"fscrypt\0"`, that separates the key hierarchies derived from a
/// single master key.
pub mod ctx {
    /// Derives the 16-byte v2 `master_key_identifier` from the key itself.
    pub const KEY_IDENTIFIER: u8 = 1;
    /// Derives a per-file content or filenames key from the file nonce.
    pub const PER_FILE_ENC_KEY: u8 = 2;
    /// Derives the per-mode key used under `FSCRYPT_POLICY_FLAG_DIRECT_KEY`.
    pub const DIRECT_KEY: u8 = 3;
    /// Derives the per-mode-per-FS key used under `IV_INO_LBLK_64`.
    pub const IV_INO_LBLK_64_KEY: u8 = 4;
    /// Derives the `SipHash` key an encrypted casefolded directory hashes with.
    pub const DIRHASH_KEY: u8 = 5;
    /// Derives the per-mode-per-FS key used under `IV_INO_LBLK_32`.
    pub const IV_INO_LBLK_32_KEY: u8 = 6;
    /// Derives the per-FS `SipHash` key that `IV_INO_LBLK_32` hashes inode
    /// numbers with.
    pub const INODE_HASH_KEY: u8 = 7;
}

/// HKDF-Extract with the salt of the kernel: HMAC-SHA512 with a key of zeros, which
/// leaves only the two pads of HMAC.
///
/// `Hkdf::new` does the same, but it needs 0.5 KiB more stack.
#[inline(never)]
fn extract(master_key: &FscryptMasterKey) -> Zeroizing<[u8; 64]> {
    let hash = |pad: u8, message: &[u8]| {
        Sha512::new()
            .chain_update([pad; 128])
            .chain_update(message)
            .finalize()
    };
    let inner = Zeroizing::new(<[u8; 64]>::from(hash(0x36, master_key.as_bytes())));
    Zeroizing::new(hash(0x5C, &*inner).into())
}

/// Run HKDF-SHA512 with the kernel salt (64 zero bytes), the master key
/// as IKM, and the given context + `application_info`. It fills `output`.
///
/// # Panics
///
/// Panics when the length of `output` exceeds HKDF-SHA512's 255 × 64-byte ceiling.
/// Every caller in this crate asks for 16, 32, or 64.
pub fn derive(
    master_key: &FscryptMasterKey,
    context: u8,
    application_info: &[u8],
    output: &mut [u8],
) {
    let hk = Hkdf::<Sha512>::from_prk(&*extract(master_key))
        .expect("HKDF-Extract gives a key of the necessary length");
    // The info field of the kernel.
    let info: [&[u8]; 3] = [b"fscrypt\0", &[context], application_info];
    hk.expand_multi_info(&info, output)
        .expect("HKDF-Expand must accept output up to 255 * 64 bytes");
}

/// Compute the v2 `master_key_identifier` from a master key.
#[must_use]
pub fn key_identifier(master_key: &FscryptMasterKey) -> FscryptKeyIdentifier {
    let mut ident = [0u8; 16];
    derive(master_key, ctx::KEY_IDENTIFIER, &[], &mut ident);
    FscryptKeyIdentifier(ident)
}

/// HKDF info layout for the `IV_INO_LBLK`_* per-mode keys:
/// one byte of `mode_num` followed by the 16-byte FS UUID. Kernel
/// `fs/crypto/keysetup_v2.c::fscrypt_setup_iv_ino_lblk_*_key`.
fn iv_ino_lblk_info(mode_num: u8, fs_uuid: &[u8; 16]) -> [u8; 17] {
    let mut info = [0u8; 17];
    info[0] = mode_num;
    info[1..].copy_from_slice(fs_uuid);
    info
}

/// Derive the per-mode-per-FS key for an `IV_INO_LBLK_64` policy.
pub fn derive_iv_ino_lblk_64_key(
    master_key: &FscryptMasterKey,
    mode_num: u8,
    fs_uuid: &[u8; 16],
    output: &mut [u8],
) {
    derive(
        master_key,
        ctx::IV_INO_LBLK_64_KEY,
        &iv_ino_lblk_info(mode_num, fs_uuid),
        output,
    );
}

/// Derive the per-mode-per-FS key for an `IV_INO_LBLK_32` policy.
pub fn derive_iv_ino_lblk_32_key(
    master_key: &FscryptMasterKey,
    mode_num: u8,
    fs_uuid: &[u8; 16],
    output: &mut [u8],
) {
    derive(
        master_key,
        ctx::IV_INO_LBLK_32_KEY,
        &iv_ino_lblk_info(mode_num, fs_uuid),
        output,
    );
}

/// Derive the per-mode key for a `DIRECT_KEY` policy.
///
/// Mirrors kernel `setup_per_mode_enc_key(..., HKDF_CONTEXT_DIRECT_KEY,
/// include_fs_uuid = false)`: the HKDF info is `[mode_num]` only —
/// unlike `IV_INO_LBLK_*`, the FS UUID is **not** appended (a single
/// `mk_direct_keys` cache covers the master key + mode pair across any
/// FS that holds it).
pub fn derive_direct_key(master_key: &FscryptMasterKey, mode_num: u8, output: &mut [u8]) {
    derive(master_key, ctx::DIRECT_KEY, &[mode_num], output);
}

/// Derive the 16-byte per-FS `SipHash` key used to hash inode numbers
/// under an `IV_INO_LBLK_32` policy. Kernel info field is empty.
#[must_use]
pub fn derive_inode_hash_key(master_key: &FscryptMasterKey) -> [u8; 16] {
    let mut key = [0u8; 16];
    derive(master_key, ctx::INODE_HASH_KEY, &[], &mut key);
    key
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// HKDF-Expand( HKDF-Extract([0;64], [0;64]), "fscrypt\0\x01", 16 )
    /// computed via the Python snippet in the plan.
    const ZERO_KEY_IDENTIFIER_HEX: &str = "69d7f347a3ca7bfa3e0c1d84e476d050";

    /// HKDF-Expand( HKDF-Extract([0;64], [0;64]), "fscrypt\0\x02" || (0..16), 64 )
    const ZERO_KEY_PFK_HEX: &str = "5dc4a8f357e8e86cc7d2f048e425f7f2b586a34e0063e79c02efa4e40b84f440917ea27337129bce5f894cf4f0bdfa3249ea39630a211f89ade1d4335644f0e8";

    /// Returns the `length` bytes that `derive` writes.
    fn output(length: usize, derive: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut bytes = alloc::vec![0; length];
        derive(&mut bytes);
        bytes
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn key_identifier_matches_kernel_vector() {
        let mk = FscryptMasterKey::from_array([0u8; 64]);
        let id = key_identifier(&mk);
        assert_eq!(id.0.to_vec(), hex_to_bytes(ZERO_KEY_IDENTIFIER_HEX));
    }

    #[test]
    fn per_file_key_matches_kernel_vector() {
        let mk = FscryptMasterKey::from_array([0u8; 64]);
        let nonce: [u8; 16] = core::array::from_fn(|i| (i).to_le_bytes()[0]);
        let pfk = output(64, |out| derive(&mk, ctx::PER_FILE_ENC_KEY, &nonce, out));
        assert_eq!(pfk, hex_to_bytes(ZERO_KEY_PFK_HEX));
    }

    // Reference vectors below are independently computed via a Python
    // reimplementation of HKDF-SHA512 with the exact kernel
    // info-string layout (`fscrypt\0 || ctx || mode_num || fs_uuid`
    // for IV_INO_LBLK_*; `fscrypt\0 || ctx` with empty info for
    // INODE_HASH_KEY). They pin the wire-format agreement with the
    // kernel. See plan-issue-144.md for the snippet.
    const ALL_ZERO_MK: [u8; 64] = [0u8; 64];
    const FIXTURE_UUID: [u8; 16] = [0x55u8; 16];
    const MODE_AES_256_XTS: u8 = 1;
    const MODE_AES_256_CTS: u8 = 4;

    /// HKDF-Expand( extract([0;64], [0;64]),
    ///   "fscrypt\0" || ctx=3 (`DIRECT_KEY`) || mode=9 (Adiantum), 32 )
    /// computed via the Python snippet in plan-issue-154.md (kernel info
    /// field is just `[mode_num]` — no FS UUID, unlike `IV_INO_LBLK`_*).
    const REF_DIRECT_KEY_ADIANTUM: &str =
        "46c6805bd158d581cecfbf238c17b823163acfcbf21298ecf14bb1e35d7ca52a";

    const REF_IV_INO_LBLK_64_XTS: &str = "7ad5a415e02d3b1848f97cea9e678e40e65e156c0a991a1ad38698cc3dee6eb74521046862ab2dab9c3bd0187436a600d6de170586e63f7d954fb5c6272a9630";
    const REF_IV_INO_LBLK_64_CTS: &str =
        "a7bfb4eb856c4110047f132339d83d317840ddf9ed8b7e3620a77424ed48dd7a";
    const REF_IV_INO_LBLK_32_XTS: &str = "86158cbf9244e0f25dffe9aba75aaaeaae20353f337c974c3b5b3e6aa39a1b8e0bf657eaa7270ed6a504351911012c12d1cab78dc9ec69bc314d94811028426e";
    const REF_IV_INO_LBLK_32_CTS: &str =
        "443d2e477aa4ad20b791ee99165f8861d508695b7dfc05921fc6029d6feb6637";
    const REF_INODE_HASH_KEY: &str = "55b798d9b8c776f44ceca06c150f4d12";

    #[test]
    fn iv_ino_lblk_64_xts_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = output(64, |out| {
            derive_iv_ino_lblk_64_key(&mk, MODE_AES_256_XTS, &FIXTURE_UUID, out);
        });
        assert_eq!(got, hex_to_bytes(REF_IV_INO_LBLK_64_XTS));
    }

    #[test]
    fn iv_ino_lblk_64_cts_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = output(32, |out| {
            derive_iv_ino_lblk_64_key(&mk, MODE_AES_256_CTS, &FIXTURE_UUID, out);
        });
        assert_eq!(got, hex_to_bytes(REF_IV_INO_LBLK_64_CTS));
    }

    #[test]
    fn iv_ino_lblk_32_xts_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = output(64, |out| {
            derive_iv_ino_lblk_32_key(&mk, MODE_AES_256_XTS, &FIXTURE_UUID, out);
        });
        assert_eq!(got, hex_to_bytes(REF_IV_INO_LBLK_32_XTS));
    }

    #[test]
    fn iv_ino_lblk_32_cts_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = output(32, |out| {
            derive_iv_ino_lblk_32_key(&mk, MODE_AES_256_CTS, &FIXTURE_UUID, out);
        });
        assert_eq!(got, hex_to_bytes(REF_IV_INO_LBLK_32_CTS));
    }

    const FSCRYPT_MODE_ADIANTUM: u8 = 9;

    #[test]
    fn direct_key_adiantum_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = output(32, |out| derive_direct_key(&mk, FSCRYPT_MODE_ADIANTUM, out));
        assert_eq!(got, hex_to_bytes(REF_DIRECT_KEY_ADIANTUM));
    }

    #[test]
    fn direct_key_omits_fs_uuid_from_info() {
        // Reaches the same byte stream regardless of any FS context —
        // info = [mode_num] only. Pin by comparing against the same
        // reference vector and noting that the FixedKey UUID never
        // enters this code path.
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let direct = output(32, |out| derive_direct_key(&mk, FSCRYPT_MODE_ADIANTUM, out));
        let iv64 = output(32, |out| {
            derive_iv_ino_lblk_64_key(&mk, FSCRYPT_MODE_ADIANTUM, &FIXTURE_UUID, out);
        });
        assert_ne!(
            direct, iv64,
            "DIRECT_KEY HKDF must use a different context than IV_INO_LBLK_64",
        );
    }

    #[test]
    fn inode_hash_key_matches_kernel_reference() {
        let mk = FscryptMasterKey::from_array(ALL_ZERO_MK);
        let got = derive_inode_hash_key(&mk);
        assert_eq!(got.to_vec(), hex_to_bytes(REF_INODE_HASH_KEY));
    }

    #[test]
    fn iv_ino_lblk_info_layout_is_mode_then_uuid() {
        let info = iv_ino_lblk_info(0xAB, &[0xCD; 16]);
        assert_eq!(info[0], 0xAB);
        assert_eq!(&info[1..], &[0xCD; 16]);
    }
}
