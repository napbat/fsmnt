//! The facts of an inode, attributes with access lists, and the volume.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use chrono::DateTime;
use fs_ext::{Ext, ExtError, ExtFileKind, ExtInode, PosixAclEntry};
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string};
use fsmnt_vfs::{
    AttributeEntry, AttributeNames, CaseRule, Detail, DeviceNumber, FileKind, FsDetails, FsResult,
    NameLimit, NameUnit, TimeRule, VolumeFeatures, VolumeInfo,
};

use super::ts_to_utc;
use crate::adapter::AtPath;
use crate::posix::known;

const ACL_ACCESS: &str = "system.posix_acl_access";
const ACL_DEFAULT: &str = "system.posix_acl_default";

const fn kind_of(kind: ExtFileKind) -> Option<FileKind> {
    Some(match kind {
        ExtFileKind::RegularFile => FileKind::File,
        ExtFileKind::Directory => FileKind::Directory,
        ExtFileKind::Symlink => FileKind::Symlink,
        ExtFileKind::Fifo => FileKind::Pipe,
        ExtFileKind::CharacterDevice => FileKind::CharDevice,
        ExtFileKind::BlockDevice => FileKind::BlockDevice,
        ExtFileKind::Socket => FileKind::Socket,
        ExtFileKind::Unknown => return None,
    })
}

pub(super) fn of(inode: &ExtInode<'_>) -> FsDetails {
    let mut details = FsDetails::default();
    details.kind = known(kind_of(inode.kind()));
    details.mode = Detail::Known(inode.mode() & 0o7777);
    details.uid = Detail::Known(inode.uid());
    details.gid = Detail::Known(inode.gid());
    // Linux counts only up to 65,000 directories in another one, and then has 1 here.
    details.links = Detail::Known(inode.links_count().into());
    details.device = inode.device_id().map_or(Detail::Absent, |device| {
        Detail::Known(DeviceNumber {
            major: device.major,
            minor: device.minor,
        })
    });
    details.file_id = Detail::Known(inode.inode_number().into());
    details.changed = known(ts_to_utc(inode.ctime()));
    details
}

/// The salvage directory is not on the volume.
pub(super) fn salvage_directory() -> FsDetails {
    let mut details = FsDetails::default();
    details.kind = Detail::Known(FileKind::Directory);
    details
}

/// Returns whether Linux shows the attribute. ext also keeps the context of an encrypted
/// file and the content of a small one as attributes.
fn is_shown(name: &str) -> bool {
    ["user.", "trusted.", "security."]
        .iter()
        .any(|class| name.starts_with(class))
        || matches!(name, ACL_ACCESS | ACL_DEFAULT)
}

pub(super) fn list_xattrs<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    path: &str,
    visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
) -> FsResult<()> {
    let inode = ext.inode(reader, inum).at(path)?;
    for attribute in inode.xattrs(reader).at(path)? {
        let name = attribute.name();
        if !is_shown(name) {
            continue;
        }
        let size = match name {
            // The list on the disk is shorter than the one for a program.
            ACL_ACCESS => linux_acl_length(inode.posix_acl_access(reader).at(path)?),
            ACL_DEFAULT => linux_acl_length(inode.posix_acl_default(reader).at(path)?),
            _ => attribute.value().len() as u64,
        };
        let entry = AttributeEntry {
            name: name.as_bytes(),
            size,
        };
        if visit(&entry).is_break() {
            break;
        }
    }
    Ok(())
}

/// Reads the value of an attribute as `getxattr` of Linux gives it.
pub(super) fn xattr<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    name: &[u8],
) -> Result<Option<Vec<u8>>, ExtError> {
    let Some(name) = str::from_utf8(name).ok().filter(|name| is_shown(name)) else {
        return Ok(None);
    };
    let inode = ext.inode(reader, inum)?;
    let entries = match name {
        ACL_ACCESS => inode.posix_acl_access(reader)?,
        ACL_DEFAULT => inode.posix_acl_default(reader)?,
        _ => return inode.xattr(reader, name),
    };
    Ok(entries.map(|entries| linux_acl(&entries)).transpose()?)
}

/// The header and one entry of an access list for a program
/// (`<linux/posix_acl_xattr.h>`).
const ACL_HEADER: [u8; 4] = [2, 0, 0, 0];
const ACL_ENTRY_SIZE: usize = 8;

fn linux_acl_length(entries: Option<Vec<PosixAclEntry>>) -> u64 {
    let count = entries.map_or(0, |entries| entries.len());
    (ACL_HEADER.len() + count * ACL_ENTRY_SIZE) as u64
}

fn linux_acl(entries: &[PosixAclEntry]) -> Result<Vec<u8>, OutOfMemory> {
    /// The identifier of an entry without a named user or group.
    const NO_ID: u32 = u32::MAX;

    let mut list = Vec::new();
    list.try_reserve_exact(ACL_HEADER.len() + entries.len() * ACL_ENTRY_SIZE)?;
    list.extend_from_slice(&ACL_HEADER);
    for entry in entries {
        let (tag, perm, id): (u16, u16, u32) = match *entry {
            PosixAclEntry::UserObj { perm } => (0x01, perm, NO_ID),
            PosixAclEntry::User { uid, perm } => (0x02, perm, uid),
            PosixAclEntry::GroupObj { perm } => (0x04, perm, NO_ID),
            PosixAclEntry::Group { gid, perm } => (0x08, perm, gid),
            PosixAclEntry::Mask { perm } => (0x10, perm, NO_ID),
            PosixAclEntry::Other { perm } => (0x20, perm, NO_ID),
        };
        list.extend_from_slice(&tag.to_le_bytes());
        list.extend_from_slice(&perm.to_le_bytes());
        list.extend_from_slice(&id.to_le_bytes());
    }
    Ok(list)
}

/// A small inode has seconds in 32 bits. A larger one has nanoseconds, and two more bits
/// for the seconds.
fn times(inode_size: u16) -> Option<TimeRule> {
    let (resolution, last, nanoseconds) = if inode_size > 128 {
        let last = i64::from(i32::MAX) + 3 * (1 << 32);
        (1, last, 999_999_999)
    } else {
        (1_000_000_000, i64::from(i32::MAX), 0)
    };
    Some(TimeRule {
        resolution,
        first: DateTime::from_timestamp(i32::MIN.into(), 0)?,
        last: DateTime::from_timestamp(last, nanoseconds)?,
    })
}

pub(super) fn volume(ext: &Ext) -> Result<VolumeInfo, OutOfMemory> {
    let mut info = VolumeInfo::default();
    info.label = Detail::Known(try_lossy_string(ext.volume_name())?);
    info.case_rule = Detail::Known(if ext.supports_casefold() {
        CaseRule::PerDirectory
    } else {
        CaseRule::Sensitive
    });
    info.name_limit = Detail::Known(NameLimit {
        length: 255,
        unit: NameUnit::Byte,
    });
    info.attribute_names = Detail::Known(AttributeNames::Linux);
    let times = known(times(ext.inode_size()));
    info.created = if ext.inode_size() > 128 {
        times
    } else {
        Detail::Absent
    };
    info.modified = times;
    info.accessed = times;
    info.changed = times;
    info.features = VolumeFeatures::HARD_LINKS
        | VolumeFeatures::SYMLINKS
        | VolumeFeatures::SPECIAL_FILES
        | VolumeFeatures::OWNERS
        | VolumeFeatures::EXTENDED_ATTRIBUTES
        | VolumeFeatures::POSIX_ACLS
        | VolumeFeatures::SPARSE_FILES
        | VolumeFeatures::STABLE_POSITIONS
        | VolumeFeatures::UNIQUE_FILE_IDS;
    info.missing = VolumeFeatures::NAMED_STREAMS
        | VolumeFeatures::SECURITY_DESCRIPTORS
        | VolumeFeatures::COMPRESSION;
    if ext.supports_encryption() {
        info.features |= VolumeFeatures::ENCRYPTION;
    } else {
        info.missing |= VolumeFeatures::ENCRYPTION;
    }
    Ok(info)
}
