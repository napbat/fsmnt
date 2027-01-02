//! Structural parsing for VHDX headers, regions, metadata, and parent locators.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::crc32c_update;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::try_push;

use super::VhdxError;
use crate::layer::sort_by_kind;
use crate::util::decode_utf16;
use crate::{ImageError, ParentPath, ParentPathKind};

pub(super) const MIB: u64 = 1024 * 1024;
/// No block and no region can start before this offset.
pub(super) const HEADER_REGION_SIZE: u64 = MIB;
/// The part of the header region that has content.
pub(super) const HEADER_SIZE: usize = REGION_TABLE2_OFFSET + REGION_TABLE_SIZE;
pub(super) const LOG_SECTOR_SIZE: usize = 4096;
/// Where the two copies of the header start.
pub(super) const HEADER_OFFSETS: [usize; 2] = [64 * 1024, 128 * 1024];
pub(super) const ACTIVE_HEADER_SIZE: usize = 4096;
pub(super) const REGION_TABLE_SIZE: usize = 64 * 1024;
pub(super) const REGION_TABLE1_OFFSET: usize = 192 * 1024;
pub(super) const REGION_TABLE2_OFFSET: usize = 256 * 1024;
const MAX_REGION_ENTRIES: usize = 2047;
const MAX_METADATA_ENTRIES: usize = 2047;
const MAX_METADATA_REGION_SIZE: usize = 16 * 1024 * 1024;
pub(super) const MAX_VIRTUAL_SIZE: u64 = 64 * 1024 * 1024 * 1024 * 1024;

/// A GUID in the byte order of a VHDX file: the first three groups are
/// little-endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub(super) const ZERO: Self = Self([0; 16]);

    /// Returns whether the field with this GUID is not in use.
    pub(super) fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    /// Reads the text form, with or without braces.
    fn parse(text: &str) -> Option<Self> {
        let text = text
            .strip_prefix('{')
            .and_then(|text| text.strip_suffix('}'))
            .unwrap_or(text);
        if !text.split('-').map(str::len).eq([8, 4, 4, 4, 12]) {
            return None;
        }
        let value = text
            .chars()
            .filter(|character| *character != '-')
            .try_fold(0_u128, |value, character| {
                Some(value << 4 | u128::from(character.to_digit(16)?))
            })?;
        let mut bytes = value.to_be_bytes();
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        Some(Self(bytes))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = &self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-",
            le_u32(bytes, 0),
            le_u16(bytes, 4),
            le_u16(bytes, 6),
            bytes[8],
            bytes[9],
        )?;
        bytes[10..]
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

pub(super) const BAT_REGION_GUID: Guid = Guid([
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
]);
pub(super) const METADATA_REGION_GUID: Guid = Guid([
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
]);
pub(super) const FILE_PARAMETERS_GUID: Guid = Guid([
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
]);
pub(super) const VIRTUAL_DISK_SIZE_GUID: Guid = Guid([
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
]);
pub(super) const VIRTUAL_DISK_ID_GUID: Guid = Guid([
    0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46,
]);
pub(super) const LOGICAL_SECTOR_SIZE_GUID: Guid = Guid([
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
]);
pub(super) const PHYSICAL_SECTOR_SIZE_GUID: Guid = Guid([
    0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56,
]);
pub(super) const PARENT_LOCATOR_GUID: Guid = Guid([
    0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c,
]);
pub(super) const VHDX_LOCATOR_TYPE_GUID: Guid = Guid([
    0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59, 0x13,
]);

#[derive(Clone, Debug)]
pub(super) struct Header {
    /// Counts the changes of the header. The newer of the two copies counts.
    pub(super) sequence: u64,
    /// Where this copy starts in the file.
    pub(super) offset: usize,
    pub(super) data_write_guid: Guid,
    pub(super) log_guid: Guid,
    pub(super) log_length: u32,
    pub(super) log_offset: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Region {
    pub(super) offset: u64,
    pub(super) length: u32,
}

impl Region {
    fn end(self) -> Result<u64, VhdxError> {
        self.offset
            .checked_add(u64::from(self.length))
            .ok_or(VhdxError::OutOfBounds)
    }

    /// Returns whether the region has a byte of the range.
    pub(super) fn overlaps(self, offset: u64, length: u64) -> Result<bool, VhdxError> {
        let end = offset.checked_add(length).ok_or(VhdxError::OutOfBounds)?;
        Ok(self.offset < end && offset < self.end()?)
    }

    /// Returns whether the two regions have a byte in common.
    fn is_over(self, other: Self) -> Result<bool, VhdxError> {
        self.overlaps(other.offset, other.length.into())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Regions {
    pub(super) bat: Region,
    pub(super) metadata: Region,
}

/// The facts about the disk. `parent` is there only for a differencing disk.
#[derive(Clone, Debug)]
pub(super) struct Metadata {
    pub(super) block_size: u32,
    pub(super) virtual_disk_size: u64,
    pub(super) disk_id: Guid,
    pub(super) logical_sector_size: u32,
    pub(super) parent: Option<ParentLocator>,
}

#[derive(Clone, Debug)]
pub(super) struct ParentLocator {
    /// The data-write GUIDs that the parent can have.
    pub(super) linkage: Vec<Guid>,
    /// The paths, with the relative one first.
    pub(super) paths: Vec<ParentPath>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MetadataItemKind {
    FileParameters,
    VirtualDiskSize,
    VirtualDiskId,
    LogicalSectorSize,
    PhysicalSectorSize,
    ParentLocator,
    Unknown,
}

impl MetadataItemKind {
    const fn from_guid(guid: Guid) -> Self {
        match guid {
            FILE_PARAMETERS_GUID => Self::FileParameters,
            VIRTUAL_DISK_SIZE_GUID => Self::VirtualDiskSize,
            VIRTUAL_DISK_ID_GUID => Self::VirtualDiskId,
            LOGICAL_SECTOR_SIZE_GUID => Self::LogicalSectorSize,
            PHYSICAL_SECTOR_SIZE_GUID => Self::PhysicalSectorSize,
            PARENT_LOCATOR_GUID => Self::ParentLocator,
            _ => Self::Unknown,
        }
    }

    const fn expected_flags(self) -> Option<u32> {
        match self {
            Self::FileParameters | Self::ParentLocator => Some(0x4),
            Self::VirtualDiskSize
            | Self::VirtualDiskId
            | Self::LogicalSectorSize
            | Self::PhysicalSectorSize => Some(0x6),
            Self::Unknown => None,
        }
    }
}

#[derive(Default)]
struct MetadataFields {
    block_size: Option<u32>,
    has_parent: bool,
    virtual_disk_size: Option<u64>,
    virtual_disk_id: Option<Guid>,
    logical_sector_size: Option<u32>,
    physical_sector_size: Option<u32>,
    parent: Option<ParentLocator>,
}

/// Chooses the newer one of the two headers. `prefix` has [`HEADER_SIZE`] bytes.
pub(super) fn parse_active_header(prefix: &[u8]) -> Result<Header, VhdxError> {
    if !prefix.starts_with(&super::SIGNATURE) {
        return Err(VhdxError::Invalid("missing VHDX file signature"));
    }
    let [first, second] = HEADER_OFFSETS.map(|offset| parse_header(prefix, offset));
    match (first, second) {
        (Ok(first), Ok(second)) => {
            if first.sequence == second.sequence {
                return Err(VhdxError::Invalid(
                    "both VHDX headers have the same sequence number",
                ));
            }
            if first.sequence > second.sequence {
                Ok(first)
            } else {
                Ok(second)
            }
        }
        (Ok(header), Err(_)) | (Err(_), Ok(header)) => Ok(header),
        (Err(first), Err(_)) => Err(first),
    }
}

fn parse_header(prefix: &[u8], offset: usize) -> Result<Header, VhdxError> {
    let bytes = &prefix[offset..offset + ACTIVE_HEADER_SIZE];
    if bytes[..4] != *b"head" {
        return Err(VhdxError::Invalid("invalid VHDX header signature"));
    }
    validate_crc32c(bytes, 4, "VHDX header")?;
    let sequence = le_u64(bytes, 8);
    if sequence == 0 {
        return Err(VhdxError::Invalid("VHDX header sequence is zero"));
    }
    let log_guid = guid_at(bytes, 48);
    if (!log_guid.is_zero() && le_u16(bytes, 64) != 0) || le_u16(bytes, 66) != 1 {
        return Err(VhdxError::Invalid("unsupported VHDX header version"));
    }
    let log_length = le_u32(bytes, 68);
    let log_offset = le_u64(bytes, 72);
    if log_length != 0
        && (!u64::from(log_length).is_multiple_of(MIB) || !log_offset.is_multiple_of(MIB))
    {
        return Err(VhdxError::Invalid(
            "VHDX log offset or length is not 1 MiB-aligned",
        ));
    }
    Ok(Header {
        sequence,
        offset,
        data_write_guid: guid_at(bytes, 32),
        log_guid,
        log_length,
        log_offset,
    })
}

pub(super) fn parse_regions(
    prefix: &[u8],
    effective_file_length: u64,
) -> Result<Regions, VhdxError> {
    parse_region_table(
        &prefix[REGION_TABLE1_OFFSET..REGION_TABLE1_OFFSET + REGION_TABLE_SIZE],
        effective_file_length,
    )
    .or_else(|_| {
        parse_region_table(
            &prefix[REGION_TABLE2_OFFSET..REGION_TABLE2_OFFSET + REGION_TABLE_SIZE],
            effective_file_length,
        )
    })
}

fn parse_region_table(bytes: &[u8], effective_file_length: u64) -> Result<Regions, VhdxError> {
    if bytes.len() != REGION_TABLE_SIZE || bytes[..4] != *b"regi" {
        return Err(VhdxError::Invalid("invalid VHDX region-table signature"));
    }
    validate_crc32c(bytes, 4, "VHDX region table")?;
    if le_u32(bytes, 12) != 0 {
        return Err(VhdxError::Invalid(
            "VHDX region-table reserved field is nonzero",
        ));
    }
    let entry_count = usize::try_from(le_u32(bytes, 8)).map_err(|_| VhdxError::OutOfBounds)?;
    if entry_count > MAX_REGION_ENTRIES {
        return Err(VhdxError::Invalid("too many VHDX region-table entries"));
    }
    let mut bat = None;
    let mut metadata = None;
    for index in 0..entry_count {
        let offset = 16 + index * 32;
        let guid = guid_at(bytes, offset);
        let region = Region {
            offset: le_u64(bytes, offset + 16),
            length: le_u32(bytes, offset + 24),
        };
        let flags = le_u32(bytes, offset + 28);
        if flags & !1 != 0 {
            return Err(VhdxError::Invalid(
                "reserved VHDX region-table flags are set",
            ));
        }
        validate_region(region, effective_file_length)?;
        match guid {
            BAT_REGION_GUID if bat.replace(region).is_some() => {
                return Err(VhdxError::Invalid("duplicate VHDX BAT region"));
            }
            METADATA_REGION_GUID if metadata.replace(region).is_some() => {
                return Err(VhdxError::Invalid("duplicate VHDX metadata region"));
            }
            BAT_REGION_GUID | METADATA_REGION_GUID => {}
            _ if flags & 1 != 0 => {
                return Err(VhdxError::UnknownRequired {
                    structure: "region",
                    guid,
                });
            }
            _ => {}
        }
    }
    let regions = Regions {
        bat: bat.ok_or(VhdxError::Invalid("VHDX BAT region is missing"))?,
        metadata: metadata.ok_or(VhdxError::Invalid("VHDX metadata region is missing"))?,
    };
    if regions.bat.is_over(regions.metadata)? {
        return Err(VhdxError::Invalid("VHDX regions overlap"));
    }
    // The reader loads the metadata region into memory.
    let metadata_length =
        usize::try_from(regions.metadata.length).map_err(|_| VhdxError::OutOfBounds)?;
    if metadata_length > MAX_METADATA_REGION_SIZE {
        return Err(VhdxError::Invalid("VHDX metadata region is too large"));
    }
    Ok(regions)
}

fn validate_region(region: Region, file_length: u64) -> Result<(), VhdxError> {
    let end = region.end()?;
    if region.offset < MIB
        || region.length == 0
        || !region.offset.is_multiple_of(MIB)
        || !u64::from(region.length).is_multiple_of(MIB)
        || end > file_length
    {
        return Err(VhdxError::OutOfBounds);
    }
    Ok(())
}

pub(super) fn validate_layout(
    header: &Header,
    regions: Regions,
    physical_file_length: u64,
) -> Result<(), VhdxError> {
    if header.log_length == 0 {
        return Ok(());
    }
    let log = Region {
        offset: header.log_offset,
        length: header.log_length,
    };
    validate_region(log, physical_file_length)?;
    if log.is_over(regions.bat)? || log.is_over(regions.metadata)? {
        return Err(VhdxError::Invalid("VHDX log and region overlap"));
    }
    Ok(())
}

pub(super) fn parse_metadata(bytes: &[u8]) -> Result<Metadata, ImageError> {
    if bytes.len() < 32 || bytes[..8] != *b"metadata" {
        return Err(VhdxError::Invalid("invalid VHDX metadata-table signature").into());
    }
    if bytes[8..10] != [0_u8; 2] || bytes[12..32].iter().any(|byte| *byte != 0) {
        return Err(VhdxError::Invalid("VHDX metadata-table reserved fields are nonzero").into());
    }
    let entry_count = usize::from(le_u16(bytes, 10));
    let table_end = 32_usize
        .checked_add(entry_count.checked_mul(32).ok_or(VhdxError::OutOfBounds)?)
        .ok_or(VhdxError::OutOfBounds)?;
    if entry_count > MAX_METADATA_ENTRIES || table_end > bytes.len() {
        return Err(VhdxError::Invalid("invalid VHDX metadata entry count").into());
    }

    let mut fields = MetadataFields::default();
    for index in 0..entry_count {
        let entry_offset = 32 + index * 32;
        let guid = guid_at(bytes, entry_offset);
        let kind = MetadataItemKind::from_guid(guid);
        if (0..index).any(|earlier| guid_at(bytes, 32 + earlier * 32) == guid) {
            return Err(VhdxError::Invalid("VHDX metadata table contains a duplicate item").into());
        }
        let item_offset = usize::try_from(le_u32(bytes, entry_offset + 16))
            .map_err(|_| VhdxError::OutOfBounds)?;
        let item_length = usize::try_from(le_u32(bytes, entry_offset + 20))
            .map_err(|_| VhdxError::OutOfBounds)?;
        let flags = le_u32(bytes, entry_offset + 24);
        if flags & !0x7 != 0 || le_u32(bytes, entry_offset + 28) != 0 {
            return Err(VhdxError::Invalid("reserved VHDX metadata flags are set").into());
        }
        if kind
            .expected_flags()
            .is_some_and(|expected| flags != expected)
        {
            return Err(VhdxError::Invalid("known VHDX metadata item has invalid flags").into());
        }
        if flags & 0x4 != 0 && kind == MetadataItemKind::Unknown {
            return Err(VhdxError::UnknownRequired {
                structure: "metadata item",
                guid,
            }
            .into());
        }
        let item_end = item_offset
            .checked_add(item_length)
            .ok_or(VhdxError::OutOfBounds)?;
        if item_offset < table_end || item_end > bytes.len() {
            return Err(VhdxError::OutOfBounds.into());
        }
        parse_metadata_item(kind, &bytes[item_offset..item_end], &mut fields)?;
    }
    Ok(finish_metadata(fields)?)
}

fn parse_metadata_item(
    kind: MetadataItemKind,
    item: &[u8],
    fields: &mut MetadataFields,
) -> Result<(), ImageError> {
    let expected_length = match kind {
        MetadataItemKind::FileParameters | MetadataItemKind::VirtualDiskSize => Some(8),
        MetadataItemKind::VirtualDiskId => Some(16),
        MetadataItemKind::LogicalSectorSize | MetadataItemKind::PhysicalSectorSize => Some(4),
        MetadataItemKind::ParentLocator | MetadataItemKind::Unknown => None,
    };
    if expected_length.is_some_and(|expected| item.len() != expected)
        || (kind == MetadataItemKind::ParentLocator && item.is_empty())
    {
        return Err(VhdxError::Invalid("known VHDX metadata item has an invalid length").into());
    }
    match kind {
        MetadataItemKind::FileParameters => {
            fields.block_size = Some(le_u32(item, 0));
            let parameters = le_u32(item, 4);
            if parameters & !0x3 != 0 {
                return Err(VhdxError::Invalid("reserved VHDX FileParameters bits are set").into());
            }
            fields.has_parent = parameters & 2 != 0;
        }
        MetadataItemKind::VirtualDiskSize => fields.virtual_disk_size = Some(le_u64(item, 0)),
        MetadataItemKind::VirtualDiskId => {
            fields.virtual_disk_id = Some(guid_at(item, 0));
        }
        MetadataItemKind::LogicalSectorSize => fields.logical_sector_size = Some(le_u32(item, 0)),
        MetadataItemKind::PhysicalSectorSize => {
            fields.physical_sector_size = Some(le_u32(item, 0));
        }
        MetadataItemKind::ParentLocator => fields.parent = Some(parse_parent_locator(item)?),
        MetadataItemKind::Unknown => {}
    }
    Ok(())
}

fn finish_metadata(fields: MetadataFields) -> Result<Metadata, VhdxError> {
    let block_size = fields.block_size.ok_or(VhdxError::Invalid(
        "VHDX FileParameters metadata is missing",
    ))?;
    if !(1024 * 1024..=256 * 1024 * 1024).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(VhdxError::Invalid("invalid VHDX payload block size"));
    }
    let virtual_disk_size = fields.virtual_disk_size.ok_or(VhdxError::Invalid(
        "VHDX VirtualDiskSize metadata is missing",
    ))?;
    let logical_sector_size = fields.logical_sector_size.ok_or(VhdxError::Invalid(
        "VHDX LogicalSectorSize metadata is missing",
    ))?;
    let physical_sector_size = fields.physical_sector_size.ok_or(VhdxError::Invalid(
        "VHDX PhysicalSectorSize metadata is missing",
    ))?;
    let disk_id = fields
        .virtual_disk_id
        .ok_or(VhdxError::Invalid("VHDX VirtualDiskId metadata is missing"))?;
    if !matches!(logical_sector_size, 512 | 4096)
        || !matches!(physical_sector_size, 512 | 4096)
        || virtual_disk_size == 0
        || virtual_disk_size > MAX_VIRTUAL_SIZE
        || !virtual_disk_size.is_multiple_of(u64::from(logical_sector_size))
    {
        return Err(VhdxError::Invalid("invalid VHDX virtual-disk geometry"));
    }
    let parent = fields.parent.filter(|_| fields.has_parent);
    if fields.has_parent && parent.is_none() {
        return Err(VhdxError::Invalid(
            "differencing VHDX has no parent locator",
        ));
    }
    Ok(Metadata {
        block_size,
        virtual_disk_size,
        disk_id,
        logical_sector_size,
        parent,
    })
}

fn parse_parent_locator(bytes: &[u8]) -> Result<ParentLocator, ImageError> {
    if bytes.len() < 20 || guid_at(bytes, 0) != VHDX_LOCATOR_TYPE_GUID {
        return Err(VhdxError::Invalid("unsupported VHDX parent-locator type").into());
    }
    if le_u16(bytes, 16) != 0 {
        return Err(VhdxError::Invalid("VHDX parent-locator reserved field is nonzero").into());
    }
    let entry_count = usize::from(le_u16(bytes, 18));
    let table_end = 20_usize
        .checked_add(entry_count.checked_mul(12).ok_or(VhdxError::OutOfBounds)?)
        .ok_or(VhdxError::OutOfBounds)?;
    if table_end > bytes.len() {
        return Err(VhdxError::OutOfBounds.into());
    }

    let mut linkage = Vec::new();
    let mut paths = Vec::new();
    let mut keys = Vec::new();
    for index in 0..entry_count {
        let entry = 20 + index * 12;
        let key_offset =
            usize::try_from(le_u32(bytes, entry)).map_err(|_| VhdxError::OutOfBounds)?;
        let value_offset =
            usize::try_from(le_u32(bytes, entry + 4)).map_err(|_| VhdxError::OutOfBounds)?;
        let key_length = usize::from(le_u16(bytes, entry + 8));
        let value_length = usize::from(le_u16(bytes, entry + 10));
        if key_length == 0 {
            return Err(VhdxError::Invalid("VHDX parent-locator key is empty").into());
        }
        if key_offset < table_end || value_offset < table_end {
            return Err(
                VhdxError::Invalid("VHDX parent-locator string overlaps its entry table").into(),
            );
        }
        let key = decode_utf16_range(bytes, key_offset, key_length)?;
        if keys.contains(&key) {
            return Err(VhdxError::Invalid("VHDX parent-locator contains a duplicate key").into());
        }
        let value = decode_utf16_range(bytes, value_offset, value_length)?;
        let kind = match key.as_str() {
            "parent_linkage" | "parent_linkage2" => {
                let guid = Guid::parse(&value)
                    .ok_or(VhdxError::Invalid("invalid VHDX parent-linkage GUID"))?;
                if !linkage.contains(&guid) {
                    try_push(&mut linkage, guid)?;
                }
                None
            }
            "relative_path" => Some(ParentPathKind::Relative),
            "volume_path" => Some(ParentPathKind::Volume),
            "absolute_win32_path" => Some(ParentPathKind::Absolute),
            _ => None,
        };
        if let Some(kind) = kind {
            try_push(&mut paths, ParentPath { kind, value })?;
        }
        try_push(&mut keys, key)?;
    }
    if linkage.is_empty() {
        return Err(VhdxError::Invalid("VHDX parent locator has no parent linkage").into());
    }
    sort_by_kind(&mut paths);
    Ok(ParentLocator { linkage, paths })
}

fn decode_utf16_range(bytes: &[u8], offset: usize, length: usize) -> Result<String, ImageError> {
    let end = offset.checked_add(length).ok_or(VhdxError::OutOfBounds)?;
    if length == 0 {
        return Ok(String::new());
    }
    if !length.is_multiple_of(2) || end > bytes.len() {
        return Err(VhdxError::Invalid("invalid UTF-16 VHDX metadata string").into());
    }
    let units = bytes[offset..end].as_chunks::<2>().0;
    let units = units.iter().map(|unit| u16::from_le_bytes(*unit));
    let invalid = VhdxError::Invalid("invalid UTF-16 VHDX metadata string");
    Ok(decode_utf16(units)?.ok_or(invalid)?)
}

/// Returns the number of entries in the table of a disk. `chunk_ratio` is the number
/// of blocks with one sector bitmap.
pub(super) fn bat_entry_count(
    disk_size: u64,
    block_size: u64,
    chunk_ratio: u64,
    has_parent: bool,
) -> u64 {
    let blocks = disk_size.div_ceil(block_size);
    if has_parent {
        blocks.div_ceil(chunk_ratio) * (chunk_ratio + 1)
    } else {
        // The last chunk needs no entry for a bitmap.
        blocks + blocks.saturating_sub(1) / chunk_ratio
    }
}

pub(super) fn validate_bat_capacity(region: Region, metadata: &Metadata) -> Result<(), VhdxError> {
    let count = bat_entry_count(
        metadata.virtual_disk_size,
        metadata.block_size.into(),
        chunk_ratio(metadata)?,
        metadata.parent.is_some(),
    );
    if count * 8 > u64::from(region.length) {
        return Err(VhdxError::Invalid(
            "VHDX BAT region is too small for the virtual disk",
        ));
    }
    Ok(())
}

pub(super) fn chunk_ratio(metadata: &Metadata) -> Result<u64, VhdxError> {
    let numerator = (1_u64 << 23)
        .checked_mul(u64::from(metadata.logical_sector_size))
        .ok_or(VhdxError::OutOfBounds)?;
    let ratio = numerator / u64::from(metadata.block_size);
    if ratio == 0 {
        return Err(VhdxError::Invalid("VHDX chunk ratio is zero"));
    }
    Ok(ratio)
}

fn validate_crc32c(
    bytes: &[u8],
    checksum_offset: usize,
    structure: &'static str,
) -> Result<(), VhdxError> {
    if !is_checksum(
        checksum(bytes, checksum_offset),
        le_u32(bytes, checksum_offset),
    ) {
        return Err(VhdxError::InvalidChecksum { structure });
    }
    Ok(())
}

/// Returns the CRC-32C of a structure whose checksum field is at `offset`. The
/// field counts as zero.
pub(super) fn checksum(bytes: &[u8], offset: usize) -> u32 {
    [&bytes[..offset], &[0; 4], &bytes[offset + 4..]]
        .iter()
        .fold(!0, |state, part| crc32c_update(state, part))
        ^ !0
}

pub(super) fn guid_at(bytes: &[u8], offset: usize) -> Guid {
    let bytes = bytes[offset..].first_chunk();
    Guid(*bytes.expect("the caller checked the range of the field"))
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    #[test]
    fn a_guid_has_mixed_byte_order() {
        const TEXT: &str = "b04aefb7-d19e-4a81-b789-25b8e9445913";
        for text in [TEXT, &format!("{{{TEXT}}}")] {
            assert_eq!(Guid::parse(text), Some(VHDX_LOCATOR_TYPE_GUID), "{text}");
        }
        assert_eq!(VHDX_LOCATOR_TYPE_GUID.to_string(), TEXT);
        for text in [
            "",
            "b04aefb7d19e4a81b78925b8e9445913",
            "+04aefb7-d19e-4a81-b789-25b8e9445913",
            "{b04aefb7-d19e-4a81-b789-25b8e9445913",
        ] {
            assert_eq!(Guid::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_huge_metadata_region_is_rejected_before_it_is_read() {
        let mut table = vec![0_u8; REGION_TABLE_SIZE];
        table[..4].copy_from_slice(b"regi");
        table[8..12].copy_from_slice(&2_u32.to_le_bytes());
        for (index, (guid, offset, length)) in [
            (BAT_REGION_GUID, MIB, 1_u32 << 20),
            (METADATA_REGION_GUID, 2 * MIB, 4095 << 20),
        ]
        .into_iter()
        .enumerate()
        {
            let entry = 16 + index * 32;
            table[entry..entry + 16].copy_from_slice(&guid.0);
            table[entry + 16..entry + 24].copy_from_slice(&offset.to_le_bytes());
            table[entry + 24..entry + 28].copy_from_slice(&length.to_le_bytes());
            table[entry + 28..entry + 32].copy_from_slice(&1_u32.to_le_bytes());
        }
        let sum = checksum(&table, 4);
        table[4..8].copy_from_slice(&sum.to_le_bytes());
        // The log can state a file length far beyond the container.
        assert!(matches!(
            parse_region_table(&table, 1 << 40),
            Err(VhdxError::Invalid("VHDX metadata region is too large"))
        ));
    }
}
