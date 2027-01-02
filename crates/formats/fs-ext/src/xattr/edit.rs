//! Changes to the list of attributes in an inode or in a block.
//!
//! Both have entries from the start and values from the end. A change reads all of
//! them, and writes them again without gaps.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use super::{
    RawXattrBlockHeader, RawXattrEntry, XATTR_MAGIC, align4, entry_name_range, entry_value,
    has_ibody_magic, next_entry, read_value_words, validate_block_header, xattr_block_hash,
    xattr_hash_entry,
};
use crate::error::{ExtError, Result};

/// The entries in a block come after its header, and their offsets count from the
/// start of the block.
const BLOCK_ENTRIES: usize = size_of::<RawXattrBlockHeader>();
/// The entries in an inode come after the magic number. Their offsets count from
/// the first one.
const INODE_ENTRIES: usize = 4;
const ENTRY: usize = size_of::<RawXattrEntry>();

/// The name of an attribute as it is on the disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AttributeName<'n> {
    /// The number of the class.
    pub(crate) index: u8,
    /// The name without its class.
    pub(crate) suffix: &'n [u8],
}

pub(crate) const ACL_ACCESS: AttributeName<'static> = AttributeName {
    index: 2,
    suffix: b"",
};
pub(crate) const ACL_DEFAULT: AttributeName<'static> = AttributeName {
    index: 3,
    suffix: b"",
};

impl<'n> AttributeName<'n> {
    /// Divides the name that a program uses. Returns an error for a name that only
    /// the filesystem itself can have.
    pub(crate) fn parse(name: &'n [u8]) -> Result<Self> {
        match name {
            b"system.posix_acl_access" => return Ok(ACL_ACCESS),
            b"system.posix_acl_default" => return Ok(ACL_DEFAULT),
            _ => {}
        }
        let classes: [(u8, &[u8]); 3] = [(1, b"user."), (4, b"trusted."), (6, b"security.")];
        for (index, prefix) in classes {
            if let Some(suffix) = name.strip_prefix(prefix)
                && !suffix.is_empty()
            {
                if suffix.len() > 255 || suffix.contains(&0) {
                    break;
                }
                return Ok(Self { index, suffix });
            }
        }
        Err(ExtError::InvalidAttribute {
            reason: "no program can store an attribute with this name",
        })
    }
}

/// Where the value of an attribute is.
#[derive(Debug)]
enum Value {
    Here(Vec<u8>),
    /// In an inode of its own.
    Inode {
        number: u32,
        size: u32,
    },
}

/// An attribute with its value.
#[derive(Debug)]
pub(crate) struct Attribute {
    index: u8,
    suffix: Vec<u8>,
    value: Value,
    hash: u32,
}

impl Attribute {
    pub(crate) fn new(name: AttributeName<'_>, value: &[u8]) -> Result<Self> {
        Ok(Self {
            index: name.index,
            suffix: try_to_vec(name.suffix)?,
            hash: xattr_hash_entry(name.suffix, &read_value_words(value)?),
            value: Value::Here(try_to_vec(value)?),
        })
    }

    pub(crate) fn has_name(&self, name: AttributeName<'_>) -> bool {
        self.index == name.index && self.suffix == name.suffix
    }

    /// Whether the value is in an inode of its own.
    pub(crate) const fn has_inode(&self) -> bool {
        matches!(self.value, Value::Inode { .. })
    }

    /// The order of the entries in a block.
    pub(crate) fn order(&self) -> (u8, usize, &[u8]) {
        (self.index, self.suffix.len(), &self.suffix)
    }

    fn value_size(&self) -> usize {
        match &self.value {
            Value::Here(value) => align4(value.len()),
            Value::Inode { .. } => 0,
        }
    }
}

/// Reads the attributes in an inode. `area` is its part after the known fields.
pub(crate) fn read_inode_list(area: &[u8], inode: u32) -> Result<Vec<Attribute>> {
    if !has_ibody_magic(area) {
        return Ok(Vec::new());
    }
    read_list(area, INODE_ENTRIES, INODE_ENTRIES, inode)
}

/// Reads the attributes in a block.
pub(crate) fn read_block_list(block: &[u8], inode: u32) -> Result<Vec<Attribute>> {
    validate_block_header(block, inode)?;
    read_list(block, BLOCK_ENTRIES, 0, inode)
}

fn read_list(buf: &[u8], start: usize, base: usize, inode: u32) -> Result<Vec<Attribute>> {
    let mut list = Vec::new();
    let mut pos = start;
    while let Some(entry) = next_entry(buf, pos, inode)? {
        let name = entry_name_range(entry, pos, buf, inode)?;
        pos = align4(name.end);
        let value = match entry.e_value_inum.get() {
            0 => Value::Here(try_to_vec(entry_value(entry, buf, base, inode)?)?),
            number => Value::Inode {
                number,
                size: entry.e_value_size.get(),
            },
        };
        let attribute = Attribute {
            index: entry.e_name_index,
            suffix: try_to_vec(&buf[name])?,
            value,
            hash: entry.e_hash.get(),
        };
        try_push(&mut list, attribute)?;
    }
    Ok(list)
}

/// Writes the attributes in an inode. Returns `false`, without a change, if they do
/// not fit.
pub(crate) fn write_inode_list(area: &mut [u8], list: &[Attribute]) -> bool {
    if list.is_empty() {
        area.fill(0);
        return true;
    }
    if area.len() < INODE_ENTRIES || !write_list(area, INODE_ENTRIES, INODE_ENTRIES, list) {
        return false;
    }
    area[..4].copy_from_slice(&XATTR_MAGIC.to_le_bytes());
    true
}

/// Makes a block of `size` bytes with the attributes. Returns `None` if they do not
/// fit. Its checksum is the work of the caller.
pub(crate) fn new_block(size: usize, list: &[Attribute]) -> Result<Option<Vec<u8>>> {
    let mut block = try_zeroed(size)?;
    if !write_list(&mut block, BLOCK_ENTRIES, 0, list) {
        return Ok(None);
    }
    block[..4].copy_from_slice(&XATTR_MAGIC.to_le_bytes());
    // One inode uses the block, and the list has one block.
    block[4..8].copy_from_slice(&1_u32.to_le_bytes());
    block[8..12].copy_from_slice(&1_u32.to_le_bytes());
    let hash = xattr_block_hash(list.iter().map(|attribute| attribute.hash));
    block[12..16].copy_from_slice(&hash.to_le_bytes());
    Ok(Some(block))
}

/// Writes entries from `start`, and their values from the end. `base` is the place
/// that the offsets count from.
fn write_list(buf: &mut [u8], start: usize, base: usize, list: &[Attribute]) -> bool {
    /// Zeros after the last entry.
    const END: usize = 4;

    let length = buf.len() & !3;
    let needed: usize = list
        .iter()
        .map(|attribute| align4(ENTRY + attribute.suffix.len()) + attribute.value_size())
        .sum();
    if start + needed + END > length {
        return false;
    }
    buf[start..].fill(0);
    let (mut entry, mut free) = (start, length);
    for attribute in list {
        let (offset, number, size) = match &attribute.value {
            Value::Here(value) if value.is_empty() => (0, 0, 0),
            Value::Here(value) => {
                free -= align4(value.len());
                buf[free..free + value.len()].copy_from_slice(value);
                (free - base, 0, value.len())
            }
            Value::Inode { number, size } => (0, *number, *size as usize),
        };
        // All lengths are smaller than a block, which has at most 64 KiB.
        let offset = u16::try_from(offset).unwrap_or(u16::MAX);
        let size = u32::try_from(size).unwrap_or(u32::MAX);
        let suffix = &attribute.suffix;
        let bytes = &mut buf[entry..entry + ENTRY + suffix.len()];
        bytes[0] = u8::try_from(suffix.len()).unwrap_or(u8::MAX);
        bytes[1] = attribute.index;
        bytes[2..4].copy_from_slice(&offset.to_le_bytes());
        bytes[4..8].copy_from_slice(&number.to_le_bytes());
        bytes[8..12].copy_from_slice(&size.to_le_bytes());
        bytes[12..16].copy_from_slice(&attribute.hash.to_le_bytes());
        bytes[ENTRY..].copy_from_slice(suffix);
        entry += align4(ENTRY + suffix.len());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChecksumState, verify_xattr_block_hashes};

    fn list(values: &[(&str, usize)]) -> Vec<Attribute> {
        let attribute = |&(name, size): &(&str, usize)| {
            let name = AttributeName::parse(name.as_bytes()).unwrap();
            Attribute::new(name, &vec![7; size]).unwrap()
        };
        values.iter().map(attribute).collect()
    }

    #[test]
    fn a_list_keeps_its_attributes_and_has_valid_hashes() {
        let attributes = list(&[("user.a", 0), ("user.bb", 5), ("security.capability", 20)]);
        let block = new_block(1024, &attributes).unwrap().unwrap();
        let report = verify_xattr_block_hashes(&block, 12).unwrap();
        assert_eq!(report.block_hash, ChecksumState::Valid);
        assert!(
            report
                .entries
                .iter()
                .all(|entry| entry.state == ChecksumState::Valid)
        );
        let found = read_block_list(&block, 12).unwrap();
        assert_eq!(format!("{found:?}"), format!("{attributes:?}"));

        let mut area = [0xFF; 124];
        assert!(write_inode_list(&mut area, &attributes));
        let found = read_inode_list(&area, 12).unwrap();
        assert_eq!(format!("{found:?}"), format!("{attributes:?}"));
        assert!(!write_inode_list(&mut area, &list(&[("user.a", 97)])));
        assert!(write_inode_list(&mut area, &list(&[("user.a", 96)])));
        assert!(write_inode_list(&mut area, &[]));
        assert_eq!(area, [0; 124]);
    }

    #[test]
    fn a_name_needs_a_class_that_programs_can_use() {
        for name in ["user.", "name", "system.data", "encryption.c", "user.a\0"] {
            assert!(AttributeName::parse(name.as_bytes()).is_err(), "{name}");
        }
    }
}
