//! Extended attributes in the inode and in a node block of their own.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{try_push, try_to_vec};

use crate::inode::FOOTER_SIZE;
use crate::io::ReadAt;
use crate::volume::{F2fs, Scratch};
use crate::{F2fsError, F2fsInode, Result};

const HEADER_SIZE: usize = 24;
const ENTRY_HEADER_SIZE: usize = 4;

const INDEX_USER: u8 = 1;
const INDEX_ACL_ACCESS: u8 = 2;
const INDEX_ACL_DEFAULT: u8 = 3;
const INDEX_TRUSTED: u8 = 4;
const INDEX_SECURITY: u8 = 6;
pub(crate) const INDEX_ENCRYPTION: u8 = 9;

/// The version of an access control list on the disk, and in Linux.
const ACL_DISK_VERSION: u32 = 1;
const ACL_LINUX_VERSION: u32 = 2;
/// The tags of the entries for a named user and a named group.
const ACL_NAMED: [u16; 2] = [0x02, 0x08];

/// An extended attribute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct F2fsXattr {
    index: u8,
    name: Vec<u8>,
    value: Vec<u8>,
}

impl F2fsXattr {
    /// Returns the raw number of the namespace.
    #[must_use]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Returns the start of the name that Linux shows, such as `user.`, or `None`
    /// for an attribute that only the filesystem uses. The name of an access control
    /// list is complete with this start.
    #[must_use]
    pub const fn prefix(&self) -> Option<&'static str> {
        match self.index {
            INDEX_USER => Some("user."),
            INDEX_ACL_ACCESS => Some("system.posix_acl_access"),
            INDEX_ACL_DEFAULT => Some("system.posix_acl_default"),
            INDEX_TRUSTED => Some("trusted."),
            INDEX_SECURITY => Some("security."),
            _ => None,
        }
    }

    /// Returns the name after the [`prefix`](Self::prefix).
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// Returns the value as `getxattr` of Linux gives it.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Returns the value without a copy.
    #[must_use]
    pub fn into_value(self) -> Vec<u8> {
        self.value
    }
}

/// An attribute in the buffer of a request.
#[derive(Clone, Copy)]
struct RawXattr<'b> {
    index: u8,
    name: &'b [u8],
    value: &'b [u8],
}

/// The attributes of an inode: the part in the inode, and then the node.
struct Areas<'b> {
    inline: &'b [u8],
    node: &'b [u8],
}

impl Areas<'_> {
    /// Joins the areas, because an entry can start in one and end in the other.
    fn join(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(self.inline.len() + self.node.len())?;
        bytes.extend_from_slice(self.inline);
        bytes.extend_from_slice(self.node);
        Ok(bytes)
    }
}

/// Calls `visit` with each attribute until it returns `false`.
fn for_each(
    number: u32,
    bytes: &[u8],
    mut visit: impl FnMut(RawXattr<'_>) -> Result<bool>,
) -> Result<()> {
    let invalid = || F2fsError::InvalidXattr {
        inode: number,
        reason: "an entry does not fit in its area",
    };
    let mut rest = bytes.get(HEADER_SIZE..).unwrap_or_default();
    // Zeros follow the last entry, if the area is not full.
    while rest.len() >= ENTRY_HEADER_SIZE && le_u32(rest, 0) != 0 {
        let name_end = ENTRY_HEADER_SIZE + usize::from(rest[1]);
        let end = name_end + usize::from(le_u16(rest, 2));
        let entry = rest.get(..end).ok_or_else(invalid)?;
        let attribute = RawXattr {
            index: entry[0],
            name: &entry[ENTRY_HEADER_SIZE..name_end],
            value: &entry[name_end..],
        };
        if !visit(attribute)? {
            break;
        }
        rest = rest.get(end.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(())
}

impl<R: ReadAt> F2fs<R> {
    /// Reads the extended attributes of a file. They include the ones that Linux
    /// does not show, which have no [`prefix`](F2fsXattr::prefix).
    ///
    /// # Errors
    ///
    /// Returns an error if the inode or its attributes are damaged, if the source
    /// fails, or if an allocation fails.
    pub fn xattrs(&self, inode: u32) -> Result<Vec<F2fsXattr>> {
        self.with_inode(inode, |inode, scratch| {
            let mut attributes = Vec::new();
            let bytes = self.read_xattrs(&inode, scratch)?;
            for_each(inode.number(), &bytes, |raw| {
                let value = match raw.index {
                    INDEX_ACL_ACCESS | INDEX_ACL_DEFAULT => linux_acl(inode.number(), raw.value)?,
                    _ => try_to_vec(raw.value)?,
                };
                let attribute = F2fsXattr {
                    index: raw.index,
                    name: try_to_vec(raw.name)?,
                    value,
                };
                try_push(&mut attributes, attribute)?;
                Ok(true)
            })?;
            Ok(attributes)
        })
    }

    /// Reads the area of the attributes. The memory must have the block of the inode.
    fn read_xattrs(&self, inode: &F2fsInode, scratch: &mut Scratch) -> Result<Vec<u8>> {
        let Scratch {
            nodes,
            inode: inode_block,
            block,
        } = scratch;
        let inline = &inode_block[inode.inline_xattrs(inode_block.len())];
        let has_node = self.read_xattr_node(inode, nodes.nat(), block)?;
        let node = if has_node {
            &block[..block.len() - FOOTER_SIZE]
        } else {
            &[]
        };
        Areas { inline, node }.join()
    }

    /// Copies the value of an attribute to `output`, and returns its length. A value
    /// that is longer than `output` is not complete.
    pub(crate) fn copy_xattr(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        name: (u8, &[u8]),
        output: &mut [u8],
    ) -> Result<Option<usize>> {
        // The attribute is usually in the inode, and needs no other block then.
        let inline = &scratch.inode[inode.inline_xattrs(scratch.inode.len())];
        match find(inode.number(), inline, name, output) {
            // The last entry of the inode can end in the node.
            Ok(None) | Err(_) if inode.xattr_node != 0 => {
                let bytes = self.read_xattrs(inode, scratch)?;
                find(inode.number(), &bytes, name, output)
            }
            result => result,
        }
    }
}

/// Copies the value of an attribute to `output`, and returns its length.
fn find(number: u32, bytes: &[u8], name: (u8, &[u8]), output: &mut [u8]) -> Result<Option<usize>> {
    let mut length = None;
    for_each(number, bytes, |raw| {
        if (raw.index, raw.name) != name {
            return Ok(true);
        }
        let count = raw.value.len().min(output.len());
        output[..count].copy_from_slice(&raw.value[..count]);
        length = Some(raw.value.len());
        Ok(false)
    })?;
    Ok(length)
}

/// Converts an access control list to the form that Linux gives to a program. The
/// disk has no identifier in an entry without a named user or group.
fn linux_acl(inode: u32, value: &[u8]) -> Result<Vec<u8>> {
    let invalid = || F2fsError::InvalidXattr {
        inode,
        reason: "the access control list is damaged",
    };
    if value.len() < 4 || le_u32(value, 0) != ACL_DISK_VERSION {
        return Err(invalid());
    }
    let mut output = Vec::new();
    // A short entry has four bytes, and the result has eight.
    output.try_reserve_exact(value.len() * 2)?;
    output.extend_from_slice(&ACL_LINUX_VERSION.to_le_bytes());
    let mut rest = &value[4..];
    while !rest.is_empty() {
        let tag = rest.first_chunk().copied().map(u16::from_le_bytes);
        let is_named = tag.is_some_and(|tag| ACL_NAMED.contains(&tag));
        let (entry, after) = rest
            .split_at_checked(if is_named { 8 } else { 4 })
            .ok_or_else(invalid)?;
        output.extend_from_slice(entry);
        if !is_named {
            output.extend_from_slice(&[0xFF; 4]);
        }
        rest = after;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_gets_an_identifier_for_each_entry() {
        let disk = [
            1, 0, 0, 0, 1, 0, 6, 0, 2, 0, 4, 0, 9, 0, 0, 0, 0x20, 0, 0, 0,
        ];
        let linux = linux_acl(5, &disk).expect("a valid list");
        assert_eq!(linux[..4], [2, 0, 0, 0]);
        assert_eq!(linux[4..12], [1, 0, 6, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(linux[12..20], [2, 0, 4, 0, 9, 0, 0, 0]);
        assert_eq!(linux.len(), 28);
        assert!(linux_acl(5, &disk[..14]).is_err());
        assert!(linux_acl(5, &disk[1..]).is_err());
    }

    #[test]
    fn an_entry_that_does_not_fit_is_an_error() {
        let mut area = [0_u8; 40];
        area[24..32].copy_from_slice(&[1, 1, 3, 0, b'n', 1, 2, 3]);
        let mut count = 0;
        for_each(5, &area, |raw| {
            assert_eq!((raw.name, raw.value), (&b"n"[..], &[1, 2, 3][..]));
            count += 1;
            Ok(true)
        })
        .expect("one attribute");
        assert_eq!(count, 1);
        area[26] = 12;
        assert!(for_each(5, &area, |_| Ok(true)).is_err());
    }
}
