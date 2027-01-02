//! The footer and the dynamic header of a VHD.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_zeroed};

use super::VhdError;
use crate::layer::sort_by_kind;
use crate::util::{self, to_u64};
use crate::{ImageError, ParentPath, ParentPathKind};

pub(super) const SECTOR_SIZE_U32: u32 = 512;
pub(super) const SECTOR_SIZE: u64 = 512;
pub(crate) const FOOTER_SIZE: usize = 512;
pub(super) const FOOTER_SIGNATURE: &[u8; 8] = b"conectix";
pub(super) const VERSION: u32 = 0x0001_0000;
pub(super) const MAX_DISK_LENGTH: u64 = 2 * 1024 * 1024 * 1024 * 1024;
pub(super) const DYNAMIC_HEADER_SIZE: usize = 1024;
const MAX_BLOCK_SIZE: u32 = 256 * 1024 * 1024;
pub(super) const MAX_PARENT_LOCATOR_BYTES: u32 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DiskType {
    Fixed,
    Dynamic,
    Differencing,
}

impl DiskType {
    pub(super) const fn number(self) -> u32 {
        match self {
            Self::Fixed => 2,
            Self::Dynamic => 3,
            Self::Differencing => 4,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Footer {
    pub(super) data_offset: u64,
    pub(super) current_size: u64,
    pub(super) disk_type: DiskType,
    pub(super) unique_id: [u8; 16],
}

impl Footer {
    /// Reads the footer at the end of the file, or else its copy at the start. Also
    /// returns its bytes, and whether it is at the end.
    pub(super) fn load(
        reader: &impl ReadAt,
        file_length: u64,
    ) -> Result<(Self, Vec<u8>, bool), ImageError> {
        let start = file_length
            .checked_sub(to_u64(FOOTER_SIZE))
            .ok_or(VhdError::InvalidFooter(
                "container is shorter than 512 bytes",
            ))?;
        let mut bytes = try_zeroed(FOOTER_SIZE)?;
        reader.read_exact_at(start, &mut bytes)?;
        let error = match Self::parse(&bytes) {
            Ok(footer) => return Ok((footer, bytes, true)),
            Err(error) => error,
        };
        reader.read_exact_at(0, &mut bytes)?;
        if !bytes.starts_with(FOOTER_SIGNATURE) {
            return Err(error.into());
        }
        let footer = Self::parse(&bytes)?;
        // A fixed disk has no copy, so this is the footer of a disk in the disk.
        if footer.disk_type == DiskType::Fixed {
            return Err(error.into());
        }
        Ok((footer, bytes, false))
    }

    /// Reads the fields of `bytes`, which is a whole footer.
    fn parse(bytes: &[u8]) -> Result<Self, VhdError> {
        if !bytes.starts_with(FOOTER_SIGNATURE) {
            return Err(VhdError::InvalidFooter("missing conectix cookie"));
        }
        if be_u32(bytes, 12) != VERSION {
            return Err(VhdError::InvalidFooter("unsupported format version"));
        }
        let features = be_u32(bytes, 8);
        if features & 2 == 0 || features & !3 != 0 {
            return Err(VhdError::InvalidFooter("invalid feature flags"));
        }
        check_checksum(bytes, 64, "footer")?;
        let current_size = be_u64(bytes, 48);
        if !is_disk_length(current_size) {
            return Err(VhdError::InvalidFooter(
                "current size is unsupported or not sector-aligned",
            ));
        }
        let disk_type = match be_u32(bytes, 60) {
            2 => DiskType::Fixed,
            3 => DiskType::Dynamic,
            4 => DiskType::Differencing,
            value => return Err(VhdError::UnsupportedDiskType(value)),
        };
        let data_offset = be_u64(bytes, 16);
        if disk_type == DiskType::Fixed && data_offset != u64::MAX {
            return Err(VhdError::InvalidFooter(
                "fixed VHD has a dynamic-header offset",
            ));
        }
        Ok(Self {
            data_offset,
            current_size,
            disk_type,
            unique_id: array_at(bytes, 68),
        })
    }
}

pub(super) struct DynamicHeader {
    pub(super) table_offset: u64,
    pub(super) max_table_entries: u32,
    pub(super) block_size: u32,
    pub(super) parent_unique_id: [u8; 16],
    /// When the parent file changed the last time. Zero if nobody knows it.
    pub(super) parent_modified: u32,
    parent_name: String,
    locators: Vec<ParentLocator>,
}

struct ParentLocator {
    platform_code: [u8; 4],
    data_space: u32,
    data_length: u32,
    data_offset: u64,
}

impl DynamicHeader {
    pub(super) fn load(
        reader: &impl ReadAt,
        footer: &Footer,
        file_length: u64,
    ) -> Result<Self, ImageError> {
        if footer
            .data_offset
            .checked_add(to_u64(DYNAMIC_HEADER_SIZE))
            .is_none_or(|end| end > file_length)
        {
            return Err(VhdError::InvalidDynamicHeader(
                "dynamic header offset is outside the container",
            )
            .into());
        }
        let mut bytes = try_zeroed(DYNAMIC_HEADER_SIZE)?;
        reader.read_exact_at(footer.data_offset, &mut bytes)?;
        Self::parse(&bytes)
    }

    /// Reads the fields of `bytes`, which is a whole header.
    fn parse(bytes: &[u8]) -> Result<Self, ImageError> {
        let invalid = |reason| Err(VhdError::InvalidDynamicHeader(reason).into());
        if !bytes.starts_with(b"cxsparse") {
            return invalid("missing cxsparse cookie");
        }
        if be_u64(bytes, 8) != u64::MAX {
            return invalid("dynamic-header data offset is not reserved");
        }
        if be_u32(bytes, 24) != VERSION {
            return invalid("unsupported dynamic-header version");
        }
        check_checksum(bytes, 36, "dynamic header")?;
        let table_offset = be_u64(bytes, 16);
        if !table_offset.is_multiple_of(SECTOR_SIZE) {
            return invalid("BAT offset is not sector-aligned");
        }
        let block_size = be_u32(bytes, 32);
        if !(SECTOR_SIZE_U32..=MAX_BLOCK_SIZE).contains(&block_size)
            || !block_size.is_power_of_two()
        {
            return invalid("block size is invalid");
        }
        let mut locators = Vec::new();
        for entry in bytes[576..].as_chunks::<24>().0.iter().take(8) {
            let locator = ParentLocator {
                platform_code: array_at(entry, 0),
                data_space: be_u32(entry, 4),
                data_length: be_u32(entry, 8),
                data_offset: be_u64(entry, 16),
            };
            if locator.data_length != 0 {
                try_push(&mut locators, locator)?;
            }
        }
        Ok(Self {
            table_offset,
            max_table_entries: be_u32(bytes, 28),
            block_size,
            parent_unique_id: array_at(bytes, 40),
            parent_modified: be_u32(bytes, 56),
            parent_name: decode_utf16(&bytes[64..576], u16::from_be_bytes)?,
            locators,
        })
    }

    /// Reads the paths of the parent, with the relative ones first.
    pub(super) fn parent_paths(
        self,
        reader: &impl ReadAt,
        file_length: u64,
    ) -> Result<Vec<ParentPath>, ImageError> {
        let mut paths = Vec::new();
        for locator in &self.locators {
            let bytes = locator.load(reader, file_length)?;
            let (kind, value) = match &locator.platform_code {
                b"W2ru" => (
                    ParentPathKind::Relative,
                    decode_utf16(&bytes, u16::from_le_bytes)?,
                ),
                b"W2ku" => (
                    ParentPathKind::Absolute,
                    decode_utf16(&bytes, u16::from_le_bytes)?,
                ),
                b"Wi2r" => (ParentPathKind::Relative, decode_legacy_path(&bytes)?),
                b"Wi2k" => (ParentPathKind::Absolute, decode_legacy_path(&bytes)?),
                _ => continue,
            };
            try_push(&mut paths, ParentPath { kind, value })?;
        }
        sort_by_kind(&mut paths);
        if !self.parent_name.is_empty() {
            let path = ParentPath {
                kind: ParentPathKind::Relative,
                value: self.parent_name,
            };
            try_push(&mut paths, path)?;
        }
        Ok(paths)
    }
}

impl ParentLocator {
    fn load(&self, reader: &impl ReadAt, file_length: u64) -> Result<Vec<u8>, ImageError> {
        if u64::from(self.data_length) > u64::from(self.data_space) * SECTOR_SIZE {
            return Err(VhdError::InvalidDynamicHeader(
                "parent locator exceeds its allocated space",
            )
            .into());
        }
        if self.data_length > MAX_PARENT_LOCATOR_BYTES {
            return Err(VhdError::InvalidDynamicHeader("parent locator path is too large").into());
        }
        if self
            .data_offset
            .checked_add(u64::from(self.data_length))
            .is_none_or(|end| end > file_length)
        {
            return Err(VhdError::OutOfBounds.into());
        }
        let length = usize::try_from(self.data_length).map_err(|_| VhdError::OutOfBounds)?;
        let mut bytes = try_zeroed(length)?;
        reader.read_exact_at(self.data_offset, &mut bytes)?;
        Ok(bytes)
    }
}

/// Returns whether a VHD can have a disk of `length` bytes.
pub(super) fn is_disk_length(length: u64) -> bool {
    (1..=MAX_DISK_LENGTH).contains(&length) && length.is_multiple_of(SECTOR_SIZE)
}

/// Returns the checksum of a structure whose checksum field is at `offset`.
pub(super) fn checksum(bytes: &[u8], offset: usize) -> u32 {
    let sum = |bytes: &[u8]| bytes.iter().map(|byte| u32::from(*byte)).sum::<u32>();
    !(sum(&bytes[..offset]) + sum(&bytes[offset + 4..]))
}

fn check_checksum(bytes: &[u8], offset: usize, structure: &'static str) -> Result<(), VhdError> {
    if !is_checksum(checksum(bytes, offset), be_u32(bytes, offset)) {
        return Err(VhdError::InvalidChecksum { structure });
    }
    Ok(())
}

/// Decodes a path that ends at a NUL or at the end of `bytes`.
pub(super) fn decode_utf16(
    bytes: &[u8],
    decode: impl Fn([u8; 2]) -> u16,
) -> Result<String, ImageError> {
    let (units, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(
            VhdError::InvalidDynamicHeader("UTF-16 parent path has an odd byte length").into(),
        );
    }
    let units = units
        .iter()
        .map(|unit| decode(*unit))
        .take_while(|unit| *unit != 0);
    let invalid = VhdError::InvalidDynamicHeader("parent path is not valid UTF-16");
    Ok(util::decode_utf16(units)?.ok_or(invalid)?)
}

/// Decodes a path of an old program. The format does not state the code page, so a
/// byte that is not UTF-8 becomes a replacement character.
fn decode_legacy_path(bytes: &[u8]) -> Result<String, OutOfMemory> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let mut path = String::new();
    for chunk in bytes[..end].utf8_chunks() {
        path.try_reserve(chunk.valid().len() + char::REPLACEMENT_CHARACTER.len_utf8())?;
        path.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            path.push(char::REPLACEMENT_CHARACTER);
        }
    }
    Ok(path)
}

pub(super) fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(array_at(bytes, offset))
}

fn be_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(array_at(bytes, offset))
}

fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    *bytes[offset..]
        .first_chunk()
        .expect("the caller checked the range of the field")
}
