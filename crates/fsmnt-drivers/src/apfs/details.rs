//! Listings in parts, the facts of an inode, attributes and the volume.

use core::ops::ControlFlow;

use chrono::DateTime;
use fs_apfs::{
    ApfsError, DirEntryType, Directory, ExtendedFields, FileType, Inode, NameComparison, Xattr,
    XattrFlags,
};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_to_string};
use fsmnt_vfs::{
    AttributeEntry, AttributeNames, CaseRule, Detail, DetailMask, DeviceNumber, FileKind,
    FsDetails, FsError, FsResult, ListDetail, ListEntry, ListOutcome, ListPosition, TimeRule,
    VolumeFeatures, VolumeInfo,
};

use super::{ApfsFormat, ApfsNode, ts_to_utc};
use crate::adapter::{AtPath, ListVisitor, link_flags};
use crate::posix::{Attempt, known, text};

const fn kind_of(file_type: FileType) -> Option<FileKind> {
    Some(match file_type {
        FileType::Regular => FileKind::File,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        FileType::Fifo => FileKind::Pipe,
        FileType::Socket => FileKind::Socket,
        FileType::CharDevice => FileKind::CharDevice,
        FileType::BlockDevice => FileKind::BlockDevice,
        FileType::Whiteout | FileType::Unknown(_) => return None,
    })
}

const fn listed_kind(file_type: DirEntryType) -> Option<FileKind> {
    Some(match file_type {
        DirEntryType::Regular => FileKind::File,
        DirEntryType::Directory => FileKind::Directory,
        DirEntryType::Symlink => FileKind::Symlink,
        DirEntryType::Fifo => FileKind::Pipe,
        DirEntryType::Socket => FileKind::Socket,
        DirEntryType::CharDevice => FileKind::CharDevice,
        DirEntryType::BlockDevice => FileKind::BlockDevice,
        DirEntryType::Unknown | DirEntryType::Whiteout | DirEntryType::Other(_) => return None,
    })
}

fn device_of(inode: &Inode) -> Result<Detail<DeviceNumber>, ApfsError> {
    if !matches!(
        inode.file_type(),
        FileType::CharDevice | FileType::BlockDevice
    ) {
        return Ok(Detail::Absent);
    }
    let device = ExtendedFields::parse(&inode.xfields)?.device();
    Ok(known(
        device.map(|(major, minor)| DeviceNumber { major, minor }),
    ))
}

pub(super) fn of(node: &ApfsNode, want: DetailMask) -> Result<FsDetails, ApfsError> {
    let inode = &node.inode;
    let mut details = FsDetails::default();
    details.kind = known(kind_of(inode.file_type()));
    details.mode = Detail::Known(inode.permissions());
    details.uid = Detail::Known(inode.owner);
    details.gid = Detail::Known(inode.group);
    details.links = if inode.is_directory() {
        // The field has the number of its entries.
        Detail::Absent
    } else {
        known(u64::try_from(inode.link_count()).ok())
    };
    if want.contains(DetailMask::DEVICE) {
        details.device = device_of(inode)?;
    }
    details.file_id = Detail::Known(node.obj_id);
    details.changed = ts_to_utc(inode.changed()).map_or(Detail::Absent, Detail::Known);
    Ok(details)
}

/// The format has the time in nanoseconds since 1970, without a sign.
fn times() -> Option<TimeRule> {
    const SECOND: u64 = 1_000_000_000;
    let seconds = i64::try_from(u64::MAX / SECOND).ok()?;
    let nanoseconds = u32::try_from(u64::MAX % SECOND).ok()?;
    Some(TimeRule {
        resolution: 1,
        first: DateTime::UNIX_EPOCH,
        last: DateTime::from_timestamp(seconds, nanoseconds)?,
    })
}

pub(super) fn volume(label: &str, names: NameComparison) -> Result<VolumeInfo, OutOfMemory> {
    let mut info = VolumeInfo::default();
    info.label = Detail::Known(try_to_string(label)?);
    info.case_rule = Detail::Known(if names.case_insensitive {
        CaseRule::Insensitive
    } else {
        CaseRule::Sensitive
    });
    info.attribute_names = Detail::Known(AttributeNames::Plain);
    let times = known(times());
    info.created = times;
    info.modified = times;
    info.accessed = times;
    info.changed = times;
    info.features = VolumeFeatures::HARD_LINKS
        | VolumeFeatures::SYMLINKS
        | VolumeFeatures::SPECIAL_FILES
        | VolumeFeatures::OWNERS
        | VolumeFeatures::EXTENDED_ATTRIBUTES
        | VolumeFeatures::SPARSE_FILES
        | VolumeFeatures::STABLE_POSITIONS
        | VolumeFeatures::UNIQUE_FILE_IDS;
    // The access lists of macOS are not those of POSIX.
    info.missing = VolumeFeatures::POSIX_ACLS
        | VolumeFeatures::NAMED_STREAMS
        | VolumeFeatures::SECURITY_DESCRIPTORS;
    Ok(info)
}

/// Returns whether the filesystem uses the attribute for itself, as for the target of a
/// symbolic link.
pub(super) const fn is_internal(attribute: &Xattr) -> bool {
    attribute.flags.contains(XattrFlags::FILE_SYSTEM_OWNED)
}

impl<R: ReadAt> ApfsFormat<R> {
    pub(super) fn list_names(
        &self,
        node: &ApfsNode,
        path: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> FsResult<ListOutcome> {
        if !node.inode.is_directory() {
            return Err(FsError::with_path(FsError::NotADirectory, path));
        }
        let directory = Directory::new(
            self.volume.catalog(),
            node.obj_id,
            self.volume.name_comparison(),
        );
        let mut attempt = Attempt::new();
        let flow = directory.list_from(&mut self.cursor(), from.to_raw(), |found| {
            let mut show = || -> FsResult<ControlFlow<()>> {
                let name = text(found.name)?;
                let mut entry = ListEntry::new(&name, ListPosition::from_raw(found.next));
                entry.file_id = Some(found.file_id);
                entry.kind = listed_kind(found.file_type);
                entry.flags = link_flags(found.file_type == DirEntryType::Symlink);
                if detail == ListDetail::Names {
                    return Ok(visit(&entry));
                }
                let (metadata, flags) = self.describe(found.file_id, found.file_type)?;
                entry.flags = flags;
                entry.metadata = Some(&metadata);
                Ok(visit(&entry))
            };
            attempt.step(show())
        });
        let flow = flow.at(path)?;
        attempt.finish(flow)
    }

    /// The resource fork is the attribute `com.apple.ResourceFork`, as macOS also shows it.
    /// The attributes of a compressed file are here, which macOS hides.
    pub(super) fn list_xattrs(
        &self,
        node: &ApfsNode,
        path: &str,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        let attributes = Xattr::list(self.volume.catalog(), &mut self.cursor(), node.obj_id);
        for attribute in attributes.at(path)? {
            if is_internal(&attribute) {
                continue;
            }
            let entry = AttributeEntry {
                name: attribute.name.as_bytes(),
                size: attribute.len(),
            };
            if visit(&entry).is_break() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn read_xattr(
        &self,
        node: &ApfsNode,
        path: &str,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        let (catalog, mut reader) = (self.volume.catalog(), self.cursor());
        let found = Xattr::find(catalog, &mut reader, node.obj_id, name).at(path)?;
        let Some(attribute) = found.filter(|attribute| !is_internal(attribute)) else {
            return Ok(None);
        };
        let count = attribute.read_at(catalog, &mut reader, self.block_size, offset, buffer);
        count.map(Some).at(path)
    }
}
