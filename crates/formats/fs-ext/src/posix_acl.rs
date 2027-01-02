//! Decoder for the Linux on-disk POSIX ACL xattr format.
//!
//! Linux stores POSIX ACLs in `system.posix_acl_access` and
//! `system.posix_acl_default` extended attributes. On the disk, ext has its own
//! layout (`fs/ext4/acl.h`): the version 1, and entries of four bytes, with four
//! more for the identifier of a named user or group. The attribute that a
//! program gets has another layout (`<linux/posix_acl_xattr.h>`, version 2).
//!
//! This module does no semantic validation (e.g. requiring
//! `USER_OBJ`/`GROUP_OBJ`/`OTHER` to be present): consumers that need
//! kernel-grade validation should layer it on top.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};

use crate::error::{ExtError, Result};

const ACL_VERSION: u32 = 0x0001;
const HEADER_SIZE: usize = 4;
const SHORT_ENTRY_SIZE: usize = 4;
const LONG_ENTRY_SIZE: usize = 8;

const ACL_USER_OBJ: u16 = 0x0001;
const ACL_USER: u16 = 0x0002;
const ACL_GROUP_OBJ: u16 = 0x0004;
const ACL_GROUP: u16 = 0x0008;
const ACL_MASK: u16 = 0x0010;
const ACL_OTHER: u16 = 0x0020;

/// A decoded POSIX ACL entry from a Linux `system.posix_acl_*` xattr.
///
/// `perm` is the raw 16-bit permission word as stored on disk. POSIX defines
/// only the low three bits (`r=4`, `w=2`, `x=1`); higher bits are passed
/// through unmodified so callers can distinguish a kernel-written ACL from a
/// corrupted or hand-crafted one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PosixAclEntry {
    /// `ACL_USER_OBJ`: permissions of the file's owning user.
    UserObj {
        /// Raw permission word for the owning user.
        perm: u16,
    },
    /// `ACL_USER`: permissions for a named user identified by `uid`.
    User {
        /// Numeric user identifier stored in the ACL entry.
        uid: u32,
        /// Raw permission word for the named user.
        perm: u16,
    },
    /// `ACL_GROUP_OBJ`: permissions of the file's owning group.
    GroupObj {
        /// Raw permission word for the owning group.
        perm: u16,
    },
    /// `ACL_GROUP`: permissions for a named group identified by `gid`.
    Group {
        /// Numeric group identifier stored in the ACL entry.
        gid: u32,
        /// Raw permission word for the named group.
        perm: u16,
    },
    /// `ACL_MASK`: maximum effective permissions for `User`/`Group`/`GroupObj`.
    Mask {
        /// Raw permission mask applied to named-user and group entries.
        perm: u16,
    },
    /// `ACL_OTHER`: permissions for everyone else.
    Other {
        /// Raw permission word for users not matched by another entry.
        perm: u16,
    },
}

/// An entry as it is on the disk.
struct RawEntry {
    offset: usize,
    size: usize,
    tag: u16,
    perm: u16,
    /// The user or the group of a long entry.
    id: u32,
}

/// Reads the entry at `offset`, or returns `None` at the end.
fn raw_entry(inode: u32, bytes: &[u8], offset: usize) -> Result<Option<RawEntry>> {
    let rest = &bytes[offset..];
    if rest.is_empty() {
        return Ok(None);
    }
    let truncated = ExtError::InvalidPosixAclLength {
        inode,
        offset: offset as u64,
        len: bytes.len(),
    };
    if rest.len() < SHORT_ENTRY_SIZE {
        return Err(truncated);
    }
    let tag = le_u16(rest, 0);
    let is_long = matches!(tag, ACL_USER | ACL_GROUP);
    let size = if is_long {
        LONG_ENTRY_SIZE
    } else {
        SHORT_ENTRY_SIZE
    };
    if rest.len() < size {
        return Err(truncated);
    }
    Ok(Some(RawEntry {
        offset,
        size,
        tag,
        perm: le_u16(rest, 2),
        id: if is_long { le_u32(rest, 4) } else { 0 },
    }))
}

fn check_version(inode: u32, bytes: &[u8]) -> Result<()> {
    if bytes.len() < HEADER_SIZE {
        return Err(ExtError::InvalidPosixAclLength {
            inode,
            offset: 0,
            len: bytes.len(),
        });
    }
    let version = le_u32(bytes, 0);
    if version != ACL_VERSION {
        return Err(ExtError::InvalidPosixAclVersion {
            inode,
            offset: 0,
            version,
        });
    }
    Ok(())
}

/// Decode an on-disk ACL into typed entries.
///
/// `inode` is used purely for diagnostics - the bytes are decoded as a
/// standalone payload.
///
/// # Errors
///
/// Returns:
/// - [`ExtError::InvalidPosixAclLength`] if `bytes` is shorter than the
///   4-byte header or ends in the middle of an entry.
/// - [`ExtError::InvalidPosixAclVersion`] if the header version is not
///   `0x0001`.
/// - [`ExtError::InvalidPosixAclTag`] if an entry carries an unknown tag.
pub(crate) fn decode(inode: u32, bytes: &[u8]) -> Result<Vec<PosixAclEntry>> {
    check_version(inode, bytes)?;
    let mut out = Vec::new();
    out.try_reserve_exact((bytes.len() - HEADER_SIZE) / SHORT_ENTRY_SIZE)?;
    let mut offset = HEADER_SIZE;
    while let Some(entry) = raw_entry(inode, bytes, offset)? {
        let RawEntry { perm, id, .. } = entry;
        out.push(match entry.tag {
            ACL_USER_OBJ => PosixAclEntry::UserObj { perm },
            ACL_USER => PosixAclEntry::User { uid: id, perm },
            ACL_GROUP_OBJ => PosixAclEntry::GroupObj { perm },
            ACL_GROUP => PosixAclEntry::Group { gid: id, perm },
            ACL_MASK => PosixAclEntry::Mask { perm },
            ACL_OTHER => PosixAclEntry::Other { perm },
            tag => {
                return Err(ExtError::InvalidPosixAclTag {
                    inode,
                    offset: offset as u64,
                    tag,
                });
            }
        });
        offset += entry.size;
    }
    Ok(out)
}

/// Puts the permission bits of `mode` in an access ACL (`posix_acl_chmod`).
/// The bits of the group go to the mask if there is one.
pub(crate) fn set_mode(inode: u32, bytes: &mut [u8], mode: u16) -> Result<()> {
    check_version(inode, bytes)?;
    let mut group = None;
    let mut offset = HEADER_SIZE;
    while let Some(entry) = raw_entry(inode, bytes, offset)? {
        let bits = match entry.tag {
            ACL_USER_OBJ => mode >> 6 & 7,
            ACL_OTHER => mode & 7,
            ACL_MASK => {
                group = Some(offset);
                mode >> 3 & 7
            }
            ACL_GROUP_OBJ => {
                group = group.or(Some(offset));
                entry.perm
            }
            _ => entry.perm,
        };
        bytes[entry.offset + 2..entry.offset + 4].copy_from_slice(&bits.to_le_bytes());
        offset += entry.size;
    }
    if let Some(offset) = group {
        let bits = mode >> 3 & 7;
        bytes[offset + 2..offset + 4].copy_from_slice(&bits.to_le_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use fsmnt_parser_core::error::ParserError;

    use super::*;

    fn push_acl_entry(buf: &mut Vec<u8>, tag: u16, perm: u16, id: u32) {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&perm.to_le_bytes());
        if matches!(tag, ACL_USER | ACL_GROUP) {
            buf.extend_from_slice(&id.to_le_bytes());
        }
    }

    #[test]
    fn decodes_expected_acl_entries() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&ACL_VERSION.to_le_bytes());
        push_acl_entry(&mut blob, ACL_USER_OBJ, 0o7, u32::MAX);
        push_acl_entry(&mut blob, ACL_USER, 0o7, 1000);
        push_acl_entry(&mut blob, ACL_GROUP_OBJ, 0o5, u32::MAX);
        push_acl_entry(&mut blob, ACL_MASK, 0o7, u32::MAX);
        push_acl_entry(&mut blob, ACL_OTHER, 0o0, u32::MAX);

        let entries = decode(42, &blob).unwrap();
        assert_eq!(
            entries,
            vec![
                PosixAclEntry::UserObj { perm: 0o7 },
                PosixAclEntry::User {
                    uid: 1000,
                    perm: 0o7,
                },
                PosixAclEntry::GroupObj { perm: 0o5 },
                PosixAclEntry::Mask { perm: 0o7 },
                PosixAclEntry::Other { perm: 0o0 },
            ]
        );
    }

    #[test]
    fn decodes_header_only_blob_as_empty() {
        // A 4-byte header with no entries is structurally valid even though
        // a kernel-written ACL always carries USER_OBJ/GROUP_OBJ/OTHER. The
        // decoder is intentionally permissive; semantic validation is the
        // caller's responsibility.
        let blob = ACL_VERSION.to_le_bytes();
        assert_eq!(decode(1, &blob).unwrap(), Vec::<PosixAclEntry>::new());
    }

    #[test]
    fn decodes_user_and_group_with_distinguishable_id_bytes() {
        // Locks little-endian byte order on the id field: a regression to
        // big-endian would read 0x04030201 instead of 0x01020304.
        let mut blob = Vec::new();
        blob.extend_from_slice(&ACL_VERSION.to_le_bytes());
        push_acl_entry(&mut blob, ACL_USER, 0o6, 0x0102_0304);
        push_acl_entry(&mut blob, ACL_GROUP, 0o4, 0x0A0B_0C0D);

        let entries = decode(7, &blob).unwrap();
        assert_eq!(
            entries,
            vec![
                PosixAclEntry::User {
                    uid: 0x0102_0304,
                    perm: 0o6,
                },
                PosixAclEntry::Group {
                    gid: 0x0A0B_0C0D,
                    perm: 0o4,
                },
            ]
        );
    }

    #[test]
    fn a_new_mode_goes_to_the_mask() {
        let acl = |user, group, mask: Option<u16>, other| {
            let mut blob = ACL_VERSION.to_le_bytes().to_vec();
            push_acl_entry(&mut blob, ACL_USER_OBJ, user, 0);
            push_acl_entry(&mut blob, ACL_USER, 0o6, 5);
            push_acl_entry(&mut blob, ACL_GROUP_OBJ, group, 0);
            if let Some(mask) = mask {
                push_acl_entry(&mut blob, ACL_MASK, mask, 0);
            }
            push_acl_entry(&mut blob, ACL_OTHER, other, 0);
            blob
        };
        let mut blob = acl(7, 5, Some(7), 1);
        set_mode(1, &mut blob, 0o640).unwrap();
        assert_eq!(blob, acl(6, 5, Some(4), 0));
        let mut blob = acl(7, 5, None, 1);
        set_mode(1, &mut blob, 0o640).unwrap();
        assert_eq!(blob, acl(6, 4, None, 0));
    }

    #[test]
    fn rejects_wrong_version() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&2u32.to_le_bytes());
        push_acl_entry(&mut blob, ACL_OTHER, 0o0, u32::MAX);

        let err = decode(77, &blob).unwrap_err();
        assert!(matches!(
            err,
            ExtError::InvalidPosixAclVersion {
                inode: 77,
                offset: 0,
                version: 2
            }
        ));
    }

    #[test]
    fn rejects_unknown_tag() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&ACL_VERSION.to_le_bytes());
        push_acl_entry(&mut blob, 0x1234, 0o7, 1);

        let err = decode(123, &blob).unwrap_err();
        assert!(matches!(
            err,
            ExtError::InvalidPosixAclTag {
                inode: 123,
                offset: 4,
                tag: 0x1234
            }
        ));
    }

    #[test]
    fn rejects_truncated_trailing_entry() {
        // Header + 1 stray byte: misaligned trailing bytes.
        let blob = [0x01, 0x00, 0x00, 0x00, 0xFF];
        let err = decode(88, &blob).unwrap_err();
        assert!(
            matches!(
                err,
                ExtError::InvalidPosixAclLength {
                    inode: 88,
                    offset: 4,
                    len: 5,
                }
            ),
            "unexpected error: {err:?}",
        );
    }

    #[test]
    fn rejects_empty_input() {
        let err = decode(9, &[]).unwrap_err();
        assert!(
            matches!(
                err,
                ExtError::InvalidPosixAclLength {
                    inode: 9,
                    offset: 0,
                    len: 0,
                }
            ),
            "unexpected error: {err:?}",
        );
    }

    #[test]
    fn rejects_truncated_header() {
        let err = decode(11, &[0x01, 0x00]).unwrap_err();
        assert!(
            matches!(
                err,
                ExtError::InvalidPosixAclLength {
                    inode: 11,
                    offset: 0,
                    len: 2,
                }
            ),
            "unexpected error: {err:?}",
        );
    }

    #[test]
    fn new_error_variants_do_not_expose_relative_offsets_as_byte_offset() {
        // The `offset` fields on these variants are buffer-relative
        // diagnostics, not absolute disk offsets. They must NOT surface
        // through `ParserError::byte_offset`, which is documented as the
        // offset within the disk image.
        let len_err = ExtError::InvalidPosixAclLength {
            inode: 1,
            offset: 4,
            len: 5,
        };
        let version_err = ExtError::InvalidPosixAclVersion {
            inode: 1,
            offset: 0,
            version: 1,
        };
        let tag_err = ExtError::InvalidPosixAclTag {
            inode: 1,
            offset: 4,
            tag: 0xABCD,
        };
        assert_eq!(ParserError::byte_offset(&len_err), None);
        assert_eq!(ParserError::byte_offset(&version_err), None);
        assert_eq!(ParserError::byte_offset(&tag_err), None);
    }
}
