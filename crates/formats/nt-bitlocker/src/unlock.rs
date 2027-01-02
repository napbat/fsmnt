use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::memory::{Spare, try_to_vec, try_zeroed};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::Decryptor;
use crate::crypto::cbc::{AesCbcDecryptor, AesCbcDiffuserDecryptor};
use crate::crypto::xts::AesXtsDecryptor;
use zerocopy::FromBytes;

use crate::io::{self, ErrorKind, ReadAt};
use crate::keys::bek::BekFile;
use crate::keys::protector::unwrap_aes_ccm;
use crate::keys::recovery::parse_recovery_password;
use crate::keys::stretch::stretch_key;
use crate::metadata::entry::{
    DatumIter, ENTRY_TYPE_FVEK, ENTRY_TYPE_VMK, VALUE_TYPE_AES_CCM, VALUE_TYPE_VMK,
};
use crate::metadata::layout::{DatumHeaderRaw, FvekAlgoPrefix};
use crate::metadata::vmk::{AesCcmDatum, VmkDatum};
use crate::metadata::{BitLockerMetadata, BitLockerVolume, EncryptionMethod, ProtectorType};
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

/// Unlocked `BitLocker` volume: a [`ReadAt`] over the decrypted data.
///
/// Many threads can read it at the same time. A read of whole sectors goes to
/// the buffer of the caller, and the volume decrypts it there. Only the rest of
/// a sector at the two ends of a read goes through a small block of plaintext,
/// which the volume keeps for the next request and zeroizes on drop.
pub struct UnlockedVolume<R> {
    pub(crate) reader: R,
    pub(crate) metadata: BitLockerMetadata,
    pub(crate) decryptor: Decryptor,
    pub(crate) sector_size: u16,
    blocks: Spare<PlainBlock>,
}

/// Decrypted sectors for the reads that do not cover a whole sector.
struct PlainBlock {
    /// The offset of the first byte. `None` if the bytes are not valid.
    start: Option<u64>,
    /// As long as the sectors that were read.
    bytes: Zeroizing<Vec<u8>>,
}

/// Size of a [`PlainBlock`] in sectors, 4 KiB for the usual sector.
///
/// A parser reads the small records of one block one after the other.
const BLOCK_SECTORS: u64 = 8;

impl<R> fmt::Debug for UnlockedVolume<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVolume")
            .field("sector_size", &self.sector_size)
            .finish_non_exhaustive()
    }
}

impl<R> UnlockedVolume<R> {
    /// Returns the validated metadata associated with the unlocked view.
    #[must_use]
    pub fn metadata(&self) -> &BitLockerMetadata {
        &self.metadata
    }

    /// Returns the logical sector size used for decryption.
    #[must_use]
    pub fn sector_size(&self) -> u16 {
        self.sector_size
    }

    /// Consume the unlocked volume, returning its parts.
    pub fn into_parts(self) -> (R, BitLockerMetadata, Decryptor) {
        (self.reader, self.metadata, self.decryptor)
    }

    /// Effective volume size in bytes, in whole sectors.
    ///
    /// The cipher works on whole sectors, so the end of a stated size that is
    /// not a multiple of the sector size cannot be read.
    fn volume_size(&self) -> u64 {
        let ss = u64::from(self.sector_size);
        self.metadata
            .total_sectors()
            .max(self.metadata.encrypted_volume_size() / ss)
            .saturating_mul(ss)
    }
}

impl<R: ReadAt> UnlockedVolume<R> {
    /// Reads and decrypts whole sectors into `buffer`.
    ///
    /// The first sectors of the volume are at another place of the disk.
    fn read_sectors(&self, mut sector: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        let ss = u64::from(self.sector_size);
        let moved = u64::from(self.metadata.nb_backup_sectors());
        while !buffer.is_empty() {
            let (disk_offset, limit) = if sector < moved {
                let offset = self
                    .metadata
                    .boot_sectors_backup_offset()
                    .checked_add(sector * ss);
                (offset, (moved - sector) * ss)
            } else {
                (sector.checked_mul(ss), u64::MAX)
            };
            let disk_offset = disk_offset.ok_or(ErrorKind::InvalidData)?;
            let length =
                usize::try_from(limit).map_or(buffer.len(), |limit| limit.min(buffer.len()));
            let (part, rest) = buffer.split_at_mut(length);
            self.reader.read_exact_at(disk_offset, part)?;
            self.decrypt(disk_offset, part);
            sector += length as u64 / ss;
            buffer = rest;
        }
        Ok(())
    }

    /// Decrypts the sectors that lie at `disk_offset`, if they are encrypted.
    fn decrypt(&self, disk_offset: u64, sectors: &mut [u8]) {
        let ss = u64::from(self.sector_size);
        let encrypted_size = self.metadata.encrypted_volume_size();
        let data = sectors.chunks_exact_mut(usize::from(self.sector_size));
        for (number, data) in (disk_offset / ss..).zip(data) {
            if number * ss < encrypted_size {
                self.decryptor.decrypt_sector_in_place(number, data);
            }
        }
    }

    /// Copies bytes of one [`PlainBlock`] from `offset`, and returns their number.
    fn read_through_block(
        &self,
        block: &mut PlainBlock,
        offset: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        let ss = u64::from(self.sector_size);
        let start = offset - offset % (BLOCK_SECTORS * ss);
        if block.start != Some(start) {
            block.start = None;
            let length = (BLOCK_SECTORS * ss).min(self.volume_size() - start);
            let length = usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
            if block.bytes.capacity() < length {
                block.bytes = Zeroizing::new(try_zeroed(length)?);
            }
            block.bytes.resize(length, 0);
            self.read_sectors(start / ss, &mut block.bytes)?;
            block.start = Some(start);
        }
        let skip = usize::try_from(offset - start).map_err(|_| ErrorKind::InvalidData)?;
        let bytes = &block.bytes[skip..];
        let count = bytes.len().min(buffer.len());
        buffer[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn read_parts(
        &self,
        block: &mut PlainBlock,
        mut offset: u64,
        mut buffer: &mut [u8],
    ) -> io::Result<()> {
        let ss = u64::from(self.sector_size);
        let sector_length = usize::from(self.sector_size);
        while !buffer.is_empty() {
            let whole = buffer.len() - buffer.len() % sector_length;
            let count = if offset.is_multiple_of(ss) && whole != 0 {
                self.read_sectors(offset / ss, &mut buffer[..whole])?;
                whole
            } else {
                // Up to the next sector, so the rest can go to the buffer.
                let rest = sector_length - usize::try_from(offset % ss).unwrap_or(0);
                let length = rest.min(buffer.len());
                self.read_through_block(block, offset, &mut buffer[..length])?
            };
            offset += count as u64;
            buffer = &mut buffer[count..];
        }
        Ok(())
    }
}

impl<R: ReadAt> ReadAt for UnlockedVolume<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let available = self.volume_size().saturating_sub(offset);
        let length =
            usize::try_from(available).map_or(buffer.len(), |length| length.min(buffer.len()));
        if length == 0 {
            return Ok(0);
        }
        let mut block = self.blocks.take().unwrap_or_else(|| PlainBlock {
            start: None,
            bytes: Zeroizing::new(Vec::new()),
        });
        let result = self.read_parts(&mut block, offset, &mut buffer[..length]);
        self.blocks.put(block);
        result?;
        Ok(length)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.volume_size())
    }
}

impl<R: ReadAt> BitLockerVolume<R> {
    /// Unlock the volume with the given credentials.
    ///
    /// On success, returns `UnlockedVolume` with a sector decryptor.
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
        let fvek_result = derive_fvek(self.metadata(), method);
        match fvek_result {
            Ok(fvek) => {
                let enc_method = self.metadata().encryption_method();
                match build_decryptor(enc_method, &fvek) {
                    Ok(decryptor) => {
                        let sector_size = self.metadata().bytes_per_sector();
                        let (reader, metadata) = self.into_parts();
                        Ok(UnlockedVolume {
                            reader,
                            metadata,
                            decryptor,
                            sector_size,
                            blocks: Spare::new(),
                        })
                    }
                    Err(source) => {
                        let (reader, metadata) = self.into_parts();
                        Err(UnlockError {
                            volume: BitLockerVolume::from_parts(reader, metadata),
                            source,
                        })
                    }
                }
            }
            Err(source) => {
                let (reader, metadata) = self.into_parts();
                Err(UnlockError {
                    volume: BitLockerVolume::from_parts(reader, metadata),
                    source,
                })
            }
        }
    }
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
fn extract_clear_key_vmk(metadata: &BitLockerMetadata) -> Result<Zeroizing<Vec<u8>>> {
    let datum_data = metadata.datum_data();
    for datum in DatumIter::new(datum_data) {
        if datum.entry_type() != ENTRY_TYPE_VMK || datum.value_type() != VALUE_TYPE_VMK {
            continue;
        }
        let vmk = VmkDatum::from_bytes(datum.raw_data())?;
        if ProtectorType::from_raw(vmk.protection_type()) != ProtectorType::ClearKey {
            continue;
        }
        let Some(ext_key) = vmk.find_external_key() else {
            continue;
        };
        let Some(aes_ccm) = vmk.find_aes_ccm() else {
            continue;
        };
        // The nested data inside an external key datum contains a key datum
        // with a standard 8-byte datum header followed by the raw key bytes.
        let nested = ext_key.nested_data();
        let kek = if let Ok((inner_hdr, _)) = DatumHeaderRaw::read_from_prefix(nested) {
            let inner_size = usize::from(inner_hdr.size.get());
            let hdr_size = size_of::<DatumHeaderRaw>();
            if inner_size <= nested.len() && inner_size >= hdr_size {
                &nested[hdr_size..inner_size]
            } else {
                nested
            }
        } else {
            nested
        };
        let wrapped = build_ccm_payload(&aes_ccm)?;

        // Try SHA-256 hashed key first
        let hash = Sha256::digest(kek);
        let kek_sized = &hash[..kek.len().min(32)];
        if let Ok(decrypted) = unwrap_aes_ccm(kek_sized, aes_ccm.nonce(), &wrapped) {
            return strip_datum_key_header(&decrypted);
        }
        // Try raw key if hash didn't work
        if (kek.len() == 16 || kek.len() == 32)
            && let Ok(decrypted) = unwrap_aes_ccm(kek, aes_ccm.nonce(), &wrapped)
        {
            return strip_datum_key_header(&decrypted);
        }
    }
    Err(BitLockerError::AuthenticationFailed)
}

/// Recover VMK from a recovery password (protector type 0x0800).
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

        let wrapped = build_ccm_payload(&aes_ccm)?;

        // BEK key is hashed with SHA-256 to derive the KEK
        let hash = Sha256::digest(key);
        let kek = &hash[..key.len().min(32)];

        if let Ok(decrypted) = unwrap_aes_ccm(kek, aes_ccm.nonce(), &wrapped) {
            return strip_datum_key_header(&decrypted);
        }

        // Try raw key if hash didn't work
        if (key.len() == 16 || key.len() == 32)
            && let Ok(decrypted) = unwrap_aes_ccm(key, aes_ccm.nonce(), &wrapped)
        {
            return strip_datum_key_header(&decrypted);
        }
    }

    Err(BitLockerError::AuthenticationFailed)
}

/// Common flow: find VMK with matching protector type, stretch key, unwrap.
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

        let wrapped = build_ccm_payload(&aes_ccm)?;

        let decrypted = unwrap_aes_ccm(&*stretched, aes_ccm.nonce(), &wrapped)
            .map_err(|_| BitLockerError::AuthenticationFailed)?;
        return strip_datum_key_header(&decrypted);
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

        let wrapped = build_ccm_payload(&aes_ccm)?;

        let kek_len = if vmk_key.len() >= 32 { 32 } else { 16 };
        let kek = &vmk_key[..kek_len.min(vmk_key.len())];

        let decrypted = unwrap_aes_ccm(kek, aes_ccm.nonce(), &wrapped)
            .map_err(|_| BitLockerError::AuthenticationFailed)?;
        return strip_datum_key_header(&decrypted);
    }

    Err(BitLockerError::InvalidMetadata {
        block_index: 0,
        reason: crate::MetadataFailure::ParseFailed {
            offset: 0,
            detail: "no FVEK datum found in metadata",
        },
    })
}

/// Build the correct sector decryptor from the encryption method and FVEK.
///
/// The FVEK bytes may include a 2-byte algorithm ID prefix.
fn build_decryptor(method: EncryptionMethod, fvek: &[u8]) -> Result<Decryptor> {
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

    match method {
        EncryptionMethod::Aes128Cbc => {
            if key_data.len() < 16 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-128-CBC FVEK too short (need 16 bytes)",
                });
            }
            Ok(Decryptor::Cbc(AesCbcDecryptor::new(try_to_vec(
                &key_data[..16],
            )?)?))
        }
        EncryptionMethod::Aes256Cbc => {
            if key_data.len() < 32 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-256-CBC FVEK too short (need 32 bytes)",
                });
            }
            Ok(Decryptor::Cbc(AesCbcDecryptor::new(try_to_vec(
                &key_data[..32],
            )?)?))
        }
        EncryptionMethod::Aes128CbcDiffuser => {
            if key_data.len() < 64 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-128-CBC+Elephant FVEK too short (need 64 bytes)",
                });
            }
            // AES-128-CBC+Elephant: 16B CBC key, 16B unused, 32B tweak key.
            // Verified against dislocker decrypt_cbc_with_diffuser().
            let cbc_key = try_to_vec(&key_data[..16])?;
            let tweak_key = try_to_vec(&key_data[32..64])?;
            Ok(Decryptor::CbcDiffuser(AesCbcDiffuserDecryptor::new(
                cbc_key, tweak_key,
            )?))
        }
        EncryptionMethod::Aes256CbcDiffuser => {
            if key_data.len() < 64 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-256-CBC+Elephant FVEK too short (need 64 bytes)",
                });
            }
            let cbc_key = try_to_vec(&key_data[..32])?;
            let tweak_key = try_to_vec(&key_data[32..64])?;
            Ok(Decryptor::CbcDiffuser(AesCbcDiffuserDecryptor::new(
                cbc_key, tweak_key,
            )?))
        }
        EncryptionMethod::Aes128Xts => {
            if key_data.len() < 32 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-128-XTS FVEK too short (need 32 bytes)",
                });
            }
            Ok(Decryptor::Xts(AesXtsDecryptor::new(try_to_vec(
                &key_data[..32],
            )?)?))
        }
        EncryptionMethod::Aes256Xts => {
            if key_data.len() < 64 {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "AES-256-XTS FVEK too short (need 64 bytes)",
                });
            }
            Ok(Decryptor::Xts(AesXtsDecryptor::new(try_to_vec(
                &key_data[..64],
            )?)?))
        }
    }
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
