use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::memory::try_to_vec;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zerocopy::FromBytes;
use zeroize::Zeroizing;

use crate::crypto::SectorCipher;
use crate::io::ReadAt;
use crate::keys::bek::BekFile;
use crate::keys::protector::unwrap_aes_ccm;
use crate::keys::recovery::parse_recovery_password;
use crate::keys::stretch::stretch_key;
use crate::metadata::entry::{
    DatumIter, ENTRY_TYPE_FVEK, ENTRY_TYPE_VMK, VALUE_TYPE_AES_CCM, VALUE_TYPE_VMK,
};
use crate::metadata::layout::FvekAlgoPrefix;
use crate::metadata::vmk::{AesCcmDatum, VmkDatum};
use crate::metadata::{BitLockerMetadata, BitLockerVolume, EncryptionMethod, ProtectorType};
use crate::volume::UnlockedVolume;
use crate::{BitLockerError, Credential, Result, UnlockMethod};

/// Error returned when `unlock()` fails, preserving the volume for retry.
#[derive(Debug)]
pub struct UnlockError<R> {
    /// Locked volume returned intact so another credential can be attempted.
    pub volume: BitLockerVolume<R>,
    /// Error raised while validating the attempted credential.
    pub source: BitLockerError,
}

impl<R> fmt::Display for UnlockError<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unlock failed: {}", self.source)
    }
}

impl<R: fmt::Debug> core::error::Error for UnlockError<R> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.source)
    }
}

impl<R: ReadAt> BitLockerVolume<R> {
    /// Unlock the volume with the given credentials.
    ///
    /// On success, returns `UnlockedVolume` with the cipher of its sectors.
    /// On failure, returns the volume back via `UnlockError` for retry.
    ///
    /// # Errors
    ///
    /// Returns `UnlockError` if credential processing, key unwrapping,
    /// or FVEK extraction fails.
    #[expect(
        clippy::result_large_err,
        reason = "the error deliberately returns the intact volume so callers can retry another credential"
    )]
    pub fn unlock(
        self,
        method: &UnlockMethod,
    ) -> core::result::Result<UnlockedVolume<R>, UnlockError<R>> {
        let cipher = make_cipher(self.metadata(), method);
        let (reader, metadata) = self.into_parts();
        match cipher {
            Ok(cipher) => Ok(UnlockedVolume::new(reader, metadata, cipher)),
            Err(source) => Err(UnlockError {
                volume: BitLockerVolume::from_parts(reader, metadata),
                source,
            }),
        }
    }
}

/// Finds the key of the volume, and expands it.
// Not inline, like the functions for the passwords: their hash states must not be on the
// stack while a cipher expands its key.
#[inline(never)]
fn make_cipher(metadata: &BitLockerMetadata, method: &UnlockMethod) -> Result<SectorCipher> {
    let fvek = derive_fvek(metadata, method)?;
    build_cipher(metadata.encryption_method(), &fvek)
}

/// Derive the FVEK from the unlock method and metadata.
fn derive_fvek(metadata: &BitLockerMetadata, method: &UnlockMethod) -> Result<Zeroizing<Vec<u8>>> {
    match method {
        UnlockMethod::Fvek(secret_bytes) => {
            Ok(Zeroizing::new(try_to_vec(secret_bytes.expose_secret())?))
        }
        UnlockMethod::Vmk(secret_bytes) => {
            let vmk_key = secret_bytes.expose_secret();
            unwrap_fvek_with_vmk(metadata, vmk_key)
        }
        UnlockMethod::Credential(credential) => {
            let vmk = derive_vmk_from_credential(metadata, credential)?;
            unwrap_fvek_with_vmk(metadata, &vmk)
        }
    }
}

/// Derive the VMK by processing a credential against metadata.
fn derive_vmk_from_credential(
    metadata: &BitLockerMetadata,
    credential: &Credential,
) -> Result<Zeroizing<Vec<u8>>> {
    match credential {
        Credential::ClearKey => extract_clear_key_vmk(metadata),
        Credential::RecoveryPassword(secret_pw) => {
            let pw = secret_pw.expose_secret();
            recover_vmk_from_password(metadata, pw)
        }
        Credential::UserPassword(secret_pw) => {
            let pw = secret_pw.expose_secret();
            recover_vmk_from_user_password(metadata, pw)
        }
        Credential::BekFile(secret_bek) => {
            let bek_bytes = secret_bek.expose_secret();
            recover_vmk_from_bek(metadata, bek_bytes)
        }
    }
}

/// Extract VMK from a clear key protector (type 0x0000).
///
/// The protector holds the key that encrypts the VMK.
fn extract_clear_key_vmk(metadata: &BitLockerMetadata) -> Result<Zeroizing<Vec<u8>>> {
    for datum in DatumIter::new(metadata.datum_data()) {
        if datum.entry_type() != ENTRY_TYPE_VMK || datum.value_type() != VALUE_TYPE_VMK {
            continue;
        }
        let vmk = VmkDatum::from_bytes(datum.raw_data())?;
        if ProtectorType::from_raw(vmk.protection_type()) != ProtectorType::ClearKey {
            continue;
        }
        let (Some(key), Some(aes_ccm)) = (vmk.find_key(), vmk.find_aes_ccm()) else {
            continue;
        };
        if let Some(vmk) = unwrap_key(key, &aes_ccm)? {
            return Ok(vmk);
        }
    }
    Err(BitLockerError::AuthenticationFailed)
}

/// Recover VMK from a recovery password (protector type 0x0800).
#[inline(never)]
fn recover_vmk_from_password(
    metadata: &BitLockerMetadata,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let groups = parse_recovery_password(password)?;

    let mut key_bytes = Zeroizing::new([0u8; 16]);
    for (i, &group) in groups.iter().enumerate() {
        key_bytes[i * 2..i * 2 + 2].copy_from_slice(&group.to_le_bytes());
    }

    let password_hash: [u8; 32] = Sha256::digest(*key_bytes).into();

    unwrap_vmk_with_hash(metadata, &password_hash, ProtectorType::RecoveryPassword)
}

/// Recover VMK from a user password (protector type 0x2000).
fn recover_vmk_from_user_password(
    metadata: &BitLockerMetadata,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let password_hash = crate::keys::password::hash_user_password(password);
    unwrap_vmk_with_hash(metadata, &password_hash, ProtectorType::Password)
}

/// Recover VMK from a BEK startup key file (protector type 0x0200).
#[inline(never)]
fn recover_vmk_from_bek(
    metadata: &BitLockerMetadata,
    bek_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let bek = BekFile::from_bytes(bek_bytes)?;
    let key = bek.key_data();

    let datum_data = metadata.datum_data();
    for datum in DatumIter::new(datum_data) {
        if datum.entry_type() != ENTRY_TYPE_VMK || datum.value_type() != VALUE_TYPE_VMK {
            continue;
        }
        let vmk = VmkDatum::from_bytes(datum.raw_data())?;
        if ProtectorType::from_raw(vmk.protection_type()) != ProtectorType::StartupKey {
            continue;
        }

        let aes_ccm = vmk.find_aes_ccm().ok_or(BitLockerError::InvalidMetadata {
            block_index: 0,
            reason: crate::MetadataFailure::ParseFailed {
                offset: 0,
                detail: "VMK datum missing AES-CCM sub-entry for BEK",
            },
        })?;

        // BEK key is hashed with SHA-256 to derive the KEK
        let hash = Sha256::digest(key);
        let kek = &hash[..key.len().min(32)];
        if let Some(vmk) = unwrap_key(kek, &aes_ccm)? {
            return Ok(vmk);
        }

        // Try raw key if hash didn't work
        if let Some(vmk) = unwrap_key(key, &aes_ccm)? {
            return Ok(vmk);
        }
    }

    Err(BitLockerError::AuthenticationFailed)
}

/// Common flow: find VMK with matching protector type, stretch key, unwrap.
#[inline(never)]
fn unwrap_vmk_with_hash(
    metadata: &BitLockerMetadata,
    password_hash: &[u8; 32],
    expected_type: ProtectorType,
) -> Result<Zeroizing<Vec<u8>>> {
    let datum_data = metadata.datum_data();
    for datum in DatumIter::new(datum_data) {
        if datum.entry_type() != ENTRY_TYPE_VMK || datum.value_type() != VALUE_TYPE_VMK {
            continue;
        }

        let vmk = VmkDatum::from_bytes(datum.raw_data())?;
        if ProtectorType::from_raw(vmk.protection_type()) != expected_type {
            continue;
        }

        let stretch = vmk
            .find_stretch_key()
            .ok_or(BitLockerError::InvalidMetadata {
                block_index: 0,
                reason: crate::MetadataFailure::ParseFailed {
                    offset: 0,
                    detail: "VMK datum missing stretch key sub-entry",
                },
            })?;

        let salt: &[u8; 16] = stretch.salt();

        // Iteration count is not stored in the stretch key datum — it is
        // implied by the algorithm (0x1000). All known BitLocker versions
        // use 0x100000 (1,048,576) iterations. Verified against dislocker
        // `stretch_user_key()` in accesses/stretch_key.c.
        let iterations = 0x10_0000u32;
        let stretched = stretch_key(password_hash, salt, iterations);

        let aes_ccm = vmk.find_aes_ccm().ok_or(BitLockerError::InvalidMetadata {
            block_index: 0,
            reason: crate::MetadataFailure::ParseFailed {
                offset: 0,
                detail: "VMK datum missing AES-CCM sub-entry",
            },
        })?;

        return unwrap_key(&*stretched, &aes_ccm)?.ok_or(BitLockerError::AuthenticationFailed);
    }

    Err(BitLockerError::AuthenticationFailed)
}

/// Strip the `datum_key_t` header from a decrypted key blob.
///
/// AES-CCM decryption of VMK and FVEK blobs produces a `datum_key_t`
/// structure: `datum_header(8) + algo(2) + padding(2) + key_bytes`.
/// This function returns just the key bytes after the 12-byte header.
///
/// Verified against dislocker's `get_payload_safe()` which skips the
/// `datum_key_t` header (size 12) to extract the raw key material.
fn strip_datum_key_header(decrypted: &Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>> {
    const DATUM_KEY_HEADER_SIZE: usize = 12; // 8 (datum_header) + 2 (algo) + 2 (padding)
    if decrypted.len() <= DATUM_KEY_HEADER_SIZE {
        return Err(BitLockerError::InvalidCredentialFormat {
            detail: "decrypted key blob too short for datum_key_t header",
        });
    }
    Ok(Zeroizing::new(try_to_vec(
        &decrypted[DATUM_KEY_HEADER_SIZE..],
    )?))
}

/// Decrypts the key in `aes_ccm` with `kek`. `None` means that `kek` is the wrong
/// key.
fn unwrap_key(kek: &[u8], aes_ccm: &AesCcmDatum<'_>) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let wrapped = build_ccm_payload(aes_ccm)?;
    match unwrap_aes_ccm(kek, aes_ccm.nonce(), &wrapped) {
        Ok(decrypted) => strip_datum_key_header(&decrypted).map(Some),
        // This says nothing about the key.
        Err(BitLockerError::OutOfMemory) => Err(BitLockerError::OutOfMemory),
        Err(_) => Ok(None),
    }
}

/// Build the CCM crate's expected `ciphertext || mac` payload from a parsed
/// [`AesCcmDatum`].
///
/// On disk the layout is `nonce(12) || mac(16) || encrypted_data`, but the
/// `ccm` crate's `decrypt` expects `ciphertext || tag`.  The nonce is passed
/// separately; this function concatenates the remaining two pieces in the
/// order the crate needs.
fn build_ccm_payload(aes_ccm: &AesCcmDatum<'_>) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    payload.try_reserve_exact(aes_ccm.encrypted_data().len() + aes_ccm.mac().len())?;
    payload.extend_from_slice(aes_ccm.encrypted_data());
    payload.extend_from_slice(aes_ccm.mac());
    Ok(payload)
}

/// Unwrap FVEK using the VMK key.
///
/// The FVEK is stored as a top-level datum with `entry_type` = 3 (FVEK) and
/// `value_type` = 5 (AES-CCM).  The datum itself is the AES-CCM encrypted
/// blob — there are no nested datums inside it.
fn unwrap_fvek_with_vmk(
    metadata: &BitLockerMetadata,
    vmk_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let datum_data = metadata.datum_data();
    for datum in DatumIter::new(datum_data) {
        if datum.entry_type() != ENTRY_TYPE_FVEK || datum.value_type() != VALUE_TYPE_AES_CCM {
            continue;
        }

        let aes_ccm = AesCcmDatum::from_header(&datum).ok_or(BitLockerError::InvalidMetadata {
            block_index: 0,
            reason: crate::MetadataFailure::ParseFailed {
                offset: 0,
                detail: "FVEK datum has AES-CCM value type but failed to parse body",
            },
        })?;

        let kek_len = if vmk_key.len() >= 32 { 32 } else { 16 };
        let kek = &vmk_key[..kek_len.min(vmk_key.len())];

        return unwrap_key(kek, &aes_ccm)?.ok_or(BitLockerError::AuthenticationFailed);
    }

    Err(BitLockerError::InvalidMetadata {
        block_index: 0,
        reason: crate::MetadataFailure::ParseFailed {
            offset: 0,
            detail: "no FVEK datum found in metadata",
        },
    })
}

/// Build the sector cipher from the encryption method and FVEK.
///
/// The FVEK bytes may include a 2-byte algorithm ID prefix.
fn build_cipher(method: EncryptionMethod, fvek: &[u8]) -> Result<SectorCipher> {
    // The decrypted FVEK may carry a 2-byte algorithm ID prefix.  Strip it
    // when the prefix is a recognised ID and the remaining bytes are still
    // long enough for the encryption method.
    let key_data = if let Ok((prefix, rest)) = FvekAlgoPrefix::read_from_prefix(fvek) {
        if prefix.is_known() && fvek.len() > required_key_size(method) {
            rest
        } else {
            fvek
        }
    } else {
        fvek
    };

    SectorCipher::new(method, key_data)
}

/// Required key size for a given encryption method.
fn required_key_size(method: EncryptionMethod) -> usize {
    match method {
        EncryptionMethod::Aes128Cbc => 16,
        EncryptionMethod::Aes256Cbc | EncryptionMethod::Aes128Xts => 32,
        EncryptionMethod::Aes128CbcDiffuser
        | EncryptionMethod::Aes256CbcDiffuser
        | EncryptionMethod::Aes256Xts => 64,
    }
}

#[cfg(test)]
mod tests;
