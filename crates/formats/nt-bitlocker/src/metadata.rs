pub mod entry;
pub mod fve_block;
pub mod header;
pub mod layout;
pub mod vmk;

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use crate::io::{self, ErrorKind, ReadAt};
use crate::redacted::Redacted;
use crate::{BitLockerError, MetadataFailure, Result};
use entry::{DatumIter, ENTRY_TYPE_VMK, VALUE_TYPE_VMK};
use fve_block::{FveBlock, V_SEVEN};
use header::VolumeHeader;
use vmk::VmkDatum;

/// The space for each metadata block.
const METADATA_AREA: u64 = 64 * 1024;

/// Per-block validation result.
#[derive(Debug, Clone)]
pub enum BlockStatus {
    /// The redundant metadata block passed signature, bounds, and CRC checks.
    Valid,
    /// The redundant metadata block was rejected for the recorded reason.
    Invalid(MetadataFailure),
}

/// Diagnostics from parsing all three FVE metadata blocks.
#[derive(Debug, Clone)]
pub struct MetadataDiagnostics {
    block_statuses: [BlockStatus; 3],
    selected_block: u8,
    has_disagreements: bool,
}

impl MetadataDiagnostics {
    /// Returns validation results for all three metadata copies.
    #[must_use]
    pub fn block_statuses(&self) -> &[BlockStatus; 3] {
        &self.block_statuses
    }

    /// Returns the zero-based index of the authoritative metadata copy.
    #[must_use]
    pub fn selected_block(&self) -> u8 {
        self.selected_block
    }

    /// Returns whether valid copies disagree on security-relevant fields.
    #[must_use]
    pub fn has_disagreements(&self) -> bool {
        self.has_disagreements
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        Self {
            block_statuses: [BlockStatus::Valid, BlockStatus::Valid, BlockStatus::Valid],
            selected_block: 0,
            has_disagreements: false,
        }
    }
}

/// Estimated maximum size for a single FVE metadata block read (1 MiB).
const MAX_FVE_BLOCK_READ: usize = 1024 * 1024;

/// Read a single FVE metadata block from the given offset through `buffer`.
fn read_fve_block<R: ReadAt>(
    reader: &R,
    offset: u64,
    block_index: u8,
    buffer: &mut [u8],
) -> Result<FveBlock> {
    let length =
        read_fill(reader, offset, buffer).map_err(|_| BitLockerError::InvalidMetadata {
            block_index,
            reason: MetadataFailure::ParseFailed {
                offset,
                detail: "I/O error reading FVE block",
            },
        })?;
    FveBlock::from_bytes(&buffer[..length], block_index)
}

/// Read as many bytes as possible into the buffer, returning the count.
fn read_fill<R: ReadAt>(reader: &R, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buffer.len() {
        let position = offset
            .checked_add(total as u64)
            .ok_or(ErrorKind::InvalidInput)?;
        match reader.read_at(position, &mut buffer[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if io_error_kind(&e) == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Validate all three FVE metadata blocks and select the authoritative copy.
///
/// # Errors
///
/// Returns `AllMetadataBlocksCorrupt` if none of the three blocks are valid, and
/// `OutOfMemory` without memory to read them.
pub fn validate_all_blocks<R: ReadAt>(
    reader: &R,
    volume_header: &VolumeHeader,
) -> Result<(FveBlock, MetadataDiagnostics)> {
    let offsets = volume_header.fve_metadata_offsets();
    let mut blocks: [Option<FveBlock>; 3] = [None, None, None];
    let mut statuses: [Option<BlockStatus>; 3] = [None, None, None];
    let mut failures: [Option<MetadataFailure>; 3] = [None, None, None];

    let mut buffer = try_zeroed(MAX_FVE_BLOCK_READ)?;
    for (i, &offset) in offsets.iter().enumerate() {
        let idx = u8::try_from(i).map_err(|_| BitLockerError::InvalidMetadata {
            block_index: u8::MAX,
            reason: MetadataFailure::ParseFailed {
                offset,
                detail: "metadata block index exceeds u8",
            },
        })?;
        match read_fve_block(reader, offset, idx, &mut buffer) {
            Ok(block) => {
                statuses[i] = Some(BlockStatus::Valid);
                blocks[i] = Some(block);
            }
            Err(BitLockerError::OutOfMemory) => return Err(BitLockerError::OutOfMemory),
            Err(error) => {
                let failure = match error {
                    BitLockerError::InvalidMetadata { reason, .. } => reason,
                    _ => MetadataFailure::ParseFailed {
                        offset,
                        detail: "unexpected error parsing FVE block",
                    },
                };
                statuses[i] = Some(BlockStatus::Invalid(failure.clone()));
                failures[i] = Some(failure);
            }
        }
    }

    let block_statuses = [
        statuses[0]
            .take()
            .unwrap_or(BlockStatus::Invalid(MetadataFailure::InvalidSignature)),
        statuses[1]
            .take()
            .unwrap_or(BlockStatus::Invalid(MetadataFailure::InvalidSignature)),
        statuses[2]
            .take()
            .unwrap_or(BlockStatus::Invalid(MetadataFailure::InvalidSignature)),
    ];

    // Select by metadata version (highest wins), then by last-valid as tiebreaker
    let Some(selected_idx) = (0..blocks.len())
        .filter(|&i| blocks[i].is_some())
        .max_by_key(|&i| blocks[i].as_ref().map_or(0, FveBlock::metadata_version))
    else {
        return Err(BitLockerError::AllMetadataBlocksCorrupt {
            failures: failures.map(|failure| failure.unwrap_or(MetadataFailure::InvalidSignature)),
        });
    };

    // Check for disagreements among valid blocks
    let has_disagreements = blocks[selected_idx].as_ref().is_some_and(|reference| {
        blocks.iter().flatten().any(|block| {
            reference.encryption_method_raw() != block.encryption_method_raw()
                || reference.volume_guid() != block.volume_guid()
        })
    });

    let Some(selected_block) = blocks[selected_idx].take() else {
        return Err(BitLockerError::AllMetadataBlocksCorrupt {
            failures: [
                MetadataFailure::InvalidSignature,
                MetadataFailure::InvalidSignature,
                MetadataFailure::InvalidSignature,
            ],
        });
    };

    Ok((
        selected_block,
        MetadataDiagnostics {
            block_statuses,
            selected_block: u8::try_from(selected_idx).map_err(|_| {
                BitLockerError::InvalidMetadata {
                    block_index: u8::MAX,
                    reason: MetadataFailure::ParseFailed {
                        offset: 0,
                        detail: "selected metadata block index exceeds u8",
                    },
                }
            })?,
            has_disagreements,
        },
    ))
}

/// Encryption method from FVE metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionMethod {
    /// AES-128 in CBC mode with Elephant diffusion.
    Aes128CbcDiffuser, // 0x8000
    /// AES-256 in CBC mode with Elephant diffusion.
    Aes256CbcDiffuser, // 0x8001
    /// AES-128 in CBC mode without diffusion.
    Aes128Cbc, // 0x8002
    /// AES-256 in CBC mode without diffusion.
    Aes256Cbc, // 0x8003
    /// AES-128 in XTS mode.
    Aes128Xts, // 0x8004
    /// AES-256 in XTS mode.
    Aes256Xts, // 0x8005
}

impl EncryptionMethod {
    fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0x8000 => Some(Self::Aes128CbcDiffuser),
            0x8001 => Some(Self::Aes256CbcDiffuser),
            0x8002 => Some(Self::Aes128Cbc),
            0x8003 => Some(Self::Aes256Cbc),
            0x8004 => Some(Self::Aes128Xts),
            0x8005 => Some(Self::Aes256Xts),
            _ => None,
        }
    }
}

/// Key protector type from VMK datum `protection_type` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectorType {
    /// VMK is stored under an unencrypted clear-key protector.
    ClearKey, // 0x0000
    /// VMK is protected by the platform TPM.
    Tpm, // 0x0100
    /// VMK is protected by an external startup-key file.
    StartupKey, // 0x0200
    /// VMK requires both TPM state and a user PIN.
    TpmPin, // 0x0500
    /// VMK is protected by a numerical recovery password.
    RecoveryPassword, // 0x0800
    /// VMK is protected by a user password.
    Password, // 0x2000
    /// An unrecognized on-disk protector identifier.
    Unknown(u16),
}

impl ProtectorType {
    /// Decodes an on-disk protector identifier without rejecting unknown IDs.
    #[must_use]
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            0x0000 => Self::ClearKey,
            0x0100 => Self::Tpm,
            0x0200 => Self::StartupKey,
            0x0500 => Self::TpmPin,
            0x0800 => Self::RecoveryPassword,
            0x2000 => Self::Password,
            other => Self::Unknown(other),
        }
    }
}

/// Encryption state derived from FVE metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptionState {
    /// All protected volume sectors are encrypted.
    FullyEncrypted,
    /// The volume data is currently decrypted.
    Decrypted,
    /// An encryption or decryption conversion is in progress.
    SwitchingEncryption,
    /// A conversion operation is paused.
    SwitchPaused,
    /// An unrecognized on-disk conversion state.
    Unknown(u16),
}

impl EncryptionState {
    /// Decodes an on-disk encryption-state identifier.
    #[must_use]
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            1 => Self::Decrypted,
            2 => Self::SwitchingEncryption,
            3 => Self::SwitchPaused,
            4 => Self::FullyEncrypted,
            other => Self::Unknown(other),
        }
    }
}

/// Summary of a key protector (type + GUID) without secrets.
#[derive(Debug, Clone)]
pub struct KeyProtectorInfo {
    protector_type: ProtectorType,
    guid: [u8; 16],
}

impl KeyProtectorInfo {
    /// Returns the mechanism used to protect this VMK.
    #[must_use]
    pub fn protector_type(&self) -> ProtectorType {
        self.protector_type
    }

    /// Returns the key protector's persistent identifier.
    #[must_use]
    pub fn guid(&self) -> &[u8; 16] {
        &self.guid
    }
}

/// Parsed `BitLocker` volume metadata.
///
/// Aggregates data from the volume header and the selected FVE metadata block.
/// Exposes forensic-safe information (no secrets).
#[derive(Debug)]
pub struct BitLockerMetadata {
    encryption_method: EncryptionMethod,
    encryption_state: EncryptionState,
    volume_guid: [u8; 16],
    volume_serial_number: u64,
    encrypted_volume_size: u64,
    bytes_per_sector: u16,
    total_sectors: u64,
    nb_backup_sectors: u32,
    boot_sectors_backup: u64,
    fve_version: u16,
    /// Where the header of the volume states the metadata blocks.
    metadata_offsets: [u64; 3],
    /// Why a write is not safe.
    obstacle: Option<&'static str>,
    key_protectors: Vec<KeyProtectorInfo>,
    diagnostics: MetadataDiagnostics,
    datum_data: Redacted<Vec<u8>>,
}

impl BitLockerMetadata {
    /// Returns the sector encryption algorithm selected for the volume.
    #[must_use]
    pub fn encryption_method(&self) -> EncryptionMethod {
        self.encryption_method
    }

    /// Returns the volume's current encryption or conversion state.
    #[must_use]
    pub fn encryption_state(&self) -> EncryptionState {
        self.encryption_state
    }

    /// Returns the volume serial number from its FVE boot sector.
    #[must_use]
    pub fn volume_serial_number(&self) -> u64 {
        self.volume_serial_number
    }

    /// Returns summaries of the VMK protectors advertised by the volume.
    #[must_use]
    pub fn key_protectors(&self) -> &[KeyProtectorInfo] {
        &self.key_protectors
    }

    /// Returns the persistent `BitLocker` volume identifier.
    #[must_use]
    pub fn volume_guid(&self) -> &[u8; 16] {
        &self.volume_guid
    }

    /// Returns the number of volume bytes covered by encryption.
    #[must_use]
    pub fn encrypted_volume_size(&self) -> u64 {
        self.encrypted_volume_size
    }

    /// Returns the volume's logical sector size.
    #[must_use]
    pub fn bytes_per_sector(&self) -> u16 {
        self.bytes_per_sector
    }

    /// Returns the total number of logical sectors reported by the volume.
    #[must_use]
    pub fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    /// Number of sectors at the start of the volume that have been relocated
    /// to the backup area.
    #[must_use]
    pub fn nb_backup_sectors(&self) -> u32 {
        self.nb_backup_sectors
    }

    /// Byte offset on disk where the original boot sectors are backed up.
    #[must_use]
    pub fn boot_sectors_backup_offset(&self) -> u64 {
        self.boot_sectors_backup
    }

    /// Returns the FVE metadata format version.
    #[must_use]
    pub fn bitlocker_version(&self) -> u16 {
        self.fve_version
    }

    /// Returns validation and selection details for redundant metadata copies.
    #[must_use]
    pub fn metadata_diagnostics(&self) -> &MetadataDiagnostics {
        &self.diagnostics
    }

    /// Returns the size of the volume in bytes, in whole sectors.
    ///
    /// The cipher works on whole sectors, so the end of a stated size that is not a
    /// multiple of the sector size cannot be read.
    pub(crate) fn volume_size(&self) -> u64 {
        let sector = u64::from(self.bytes_per_sector);
        self.total_sectors
            .max(self.encrypted_volume_size / sector)
            .saturating_mul(sector)
    }

    /// Returns the length of the start of the volume that is in the backup area.
    pub(crate) fn moved_length(&self) -> u64 {
        u64::from(self.nb_backup_sectors) * u64::from(self.bytes_per_sector)
    }

    /// Returns the areas of the volume that belong to `BitLocker`, in whole sectors: the
    /// metadata blocks, and the backup area. Windows shows zeros there.
    ///
    /// Windows Vista has another layout, without such areas here.
    pub(crate) fn hidden_areas(&self) -> [Range<u64>; 4] {
        if self.fve_version < V_SEVEN {
            return [const { 0..0 }; 4];
        }
        let sector = u64::from(self.bytes_per_sector);
        let area = |start: u64, length: u64| {
            let end = start.saturating_add(length);
            start - start % sector..end.checked_next_multiple_of(sector).unwrap_or(end)
        };
        let [first, second, third] = self
            .metadata_offsets
            .map(|offset| area(offset, METADATA_AREA));
        let backup = area(self.boot_sectors_backup, self.moved_length());
        [first, second, third, backup]
    }

    /// Returns why a write to the volume is not safe, if there is a reason.
    pub(crate) fn obstacle(&self) -> Option<&'static str> {
        self.obstacle
    }

    /// Raw datum bytes for use during unlock-time parsing.
    #[must_use]
    pub fn datum_data(&self) -> &[u8] {
        &self.datum_data.0
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        encryption_method: EncryptionMethod,
        encrypted_volume_size: u64,
        bytes_per_sector: u16,
        total_sectors: u64,
    ) -> Self {
        Self {
            encryption_method,
            encryption_state: EncryptionState::FullyEncrypted,
            volume_guid: [0; 16],
            volume_serial_number: 0,
            encrypted_volume_size,
            bytes_per_sector,
            total_sectors,
            nb_backup_sectors: 0,
            boot_sectors_backup: 1 << 61,
            fve_version: 2,
            metadata_offsets: [1 << 60; 3],
            obstacle: None,
            key_protectors: Vec::new(),
            diagnostics: MetadataDiagnostics::new_for_test(),
            datum_data: Redacted(Vec::new()),
        }
    }
}

/// Builds volume metadata from a header and the selected FVE metadata block.
///
/// # Errors
///
/// Returns [`BitLockerError::UnsupportedEncryptionMethod`] when the FVE
/// dataset selects an encryption algorithm this crate cannot decrypt, and
/// [`BitLockerError::SectorLayoutError`] when the volume size or the
/// boot-sector backup area does not fit in 64 bits.
pub fn build_metadata(
    volume_header: &VolumeHeader,
    block: &FveBlock,
    diagnostics: MetadataDiagnostics,
) -> Result<BitLockerMetadata> {
    let method_raw = block.encryption_method_raw();
    let method_bytes = method_raw.to_le_bytes();
    let method_u16 = u16::from_le_bytes([method_bytes[0], method_bytes[1]]);
    let encryption_method = EncryptionMethod::from_raw(method_raw)
        .ok_or(BitLockerError::UnsupportedEncryptionMethod { method: method_u16 })?;

    let sector_size = u64::from(volume_header.bytes_per_sector());
    if volume_header
        .total_sectors()
        .checked_mul(sector_size)
        .is_none()
    {
        return Err(BitLockerError::SectorLayoutError {
            detail: "volume size exceeds 64 bits",
        });
    }
    if u64::from(block.nb_backup_sectors())
        .checked_mul(sector_size)
        .and_then(|length| length.checked_add(block.boot_sectors_backup_offset()))
        .is_none()
    {
        return Err(BitLockerError::SectorLayoutError {
            detail: "boot-sector backup area exceeds 64 bits",
        });
    }

    // Extract key protectors from VMK datum entries
    let mut key_protectors = Vec::new();
    for datum in DatumIter::new(block.datum_data()) {
        if datum.entry_type() == ENTRY_TYPE_VMK
            && datum.value_type() == VALUE_TYPE_VMK
            && let Ok(vmk) = VmkDatum::from_bytes(datum.raw_data())
        {
            try_push(
                &mut key_protectors,
                KeyProtectorInfo {
                    protector_type: ProtectorType::from_raw(vmk.protection_type()),
                    guid: *vmk.guid(),
                },
            )?;
        }
    }

    let mut metadata = BitLockerMetadata {
        encryption_method,
        encryption_state: EncryptionState::from_raw(block.encryption_state_raw()),
        volume_guid: *block.volume_guid(),
        volume_serial_number: volume_header.volume_serial_number(),
        encrypted_volume_size: block.encrypted_volume_size(),
        bytes_per_sector: volume_header.bytes_per_sector(),
        total_sectors: volume_header.total_sectors(),
        nb_backup_sectors: block.nb_backup_sectors(),
        boot_sectors_backup: block.boot_sectors_backup_offset(),
        fve_version: block.block_version(),
        metadata_offsets: volume_header.fve_metadata_offsets(),
        obstacle: None,
        key_protectors,
        diagnostics,
        datum_data: Redacted(try_to_vec(block.datum_data())?),
    };
    metadata.obstacle = find_obstacle(volume_header, block, &metadata);
    Ok(metadata)
}

/// Finds a reason why a write to the volume is not safe.
///
/// A suspended volume has none: its data is encrypted as always, and only the key is on
/// the volume in clear text. Windows also writes to it.
fn find_obstacle(
    header: &VolumeHeader,
    block: &FveBlock,
    metadata: &BitLockerMetadata,
) -> Option<&'static str> {
    if block.block_version() != V_SEVEN || !header.has_identifier() {
        return Some("its layout is not the one of Windows 7 and later");
    }
    let is_complete = |state| EncryptionState::from_raw(state) == EncryptionState::FullyEncrypted;
    if !is_complete(block.encryption_state_raw()) || !is_complete(block.next_state_raw()) {
        return Some("Windows still encrypts or decrypts it");
    }
    if block.encrypted_volume_size() < metadata.volume_size() {
        return Some("a part of it is not encrypted");
    }
    if block.metadata_offsets() != header.fve_metadata_offsets() {
        return Some("its header and its metadata state different places");
    }
    if metadata.diagnostics.has_disagreements() {
        return Some("its copies of the metadata are different");
    }
    let sector = header.bytes_per_sector();
    if !matches!(sector, 512 | 1024 | 2048 | 4096) {
        return Some("it has an unknown sector size");
    }
    // A write to one area must not change another one.
    let areas = metadata.hidden_areas();
    let moved = 0..metadata.moved_length();
    let is_aligned = block
        .boot_sectors_backup_offset()
        .is_multiple_of(u64::from(sector));
    let overlaps =
        |area: &Range<u64>, other: &Range<u64>| area.start < other.end && other.start < area.end;
    let is_clear = areas.iter().enumerate().all(|(index, area)| {
        !overlaps(area, &moved) && areas[..index].iter().all(|other| !overlaps(area, other))
    });
    (!is_aligned || !is_clear).then_some("its metadata areas are not valid")
}

/// Parsed `BitLocker` volume — metadata parsed, not yet unlocked.
pub struct BitLockerVolume<R> {
    reader: R,
    metadata: BitLockerMetadata,
}

impl<R> fmt::Debug for BitLockerVolume<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitLockerVolume")
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> BitLockerVolume<R> {
    /// Parse FVE metadata from a `BitLocker` volume.
    ///
    /// Reads the volume header, validates all three FVE metadata blocks,
    /// selects the authoritative copy, and builds the metadata.
    ///
    /// # Errors
    ///
    /// Returns errors for non-`BitLocker` volumes, corrupt metadata, or
    /// unsupported encryption methods.
    pub fn open(reader: R) -> Result<Self> {
        // Read volume header (first 512 bytes)
        let mut header_buf = [0u8; 512];
        reader.read_exact_at(0, &mut header_buf)?;
        let volume_header = VolumeHeader::from_bytes(&header_buf)?;

        // Validate all three FVE blocks
        let (block, diagnostics) = validate_all_blocks(&reader, &volume_header)?;

        // Build metadata from selected block
        let metadata = build_metadata(&volume_header, &block, diagnostics)?;

        Ok(Self { reader, metadata })
    }

    /// Returns the validated, non-secret volume metadata.
    #[must_use]
    pub fn metadata(&self) -> &BitLockerMetadata {
        &self.metadata
    }

    /// Consume the volume, returning the inner reader and metadata.
    pub fn into_parts(self) -> (R, BitLockerMetadata) {
        (self.reader, self.metadata)
    }

    /// Reconstruct from parts (used after `unlock()` failure).
    pub fn from_parts(reader: R, metadata: BitLockerMetadata) -> Self {
        Self { reader, metadata }
    }
}

#[cfg(test)]
mod tests;
