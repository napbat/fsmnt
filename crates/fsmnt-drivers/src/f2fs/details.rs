//! Listings in parts, the facts of an inode, attributes and the volume.

use core::ops::ControlFlow;

use fs_f2fs::{F2fsFileType, F2fsInode, F2fsSuperblock, F2fsXattr};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_to_string};
use fsmnt_vfs::{
    AttributeEntry, AttributeNames, CaseRule, Detail, DeviceNumber, FileKind, FsDetails, FsResult,
    ListDetail, ListEntry, ListOutcome, ListPosition, NameLimit, NameUnit, VolumeFeatures,
    VolumeInfo,
};

use super::{F2fsFormat, to_utc};
use crate::adapter::{AtPath, ListVisitor, link_flags};
use crate::posix::{Attempt, copy_from, known, nanosecond_times, text};

const fn kind_of(file_type: F2fsFileType) -> Option<FileKind> {
    Some(match file_type {
        F2fsFileType::Regular => FileKind::File,
        F2fsFileType::Directory => FileKind::Directory,
        F2fsFileType::SymbolicLink => FileKind::Symlink,
        F2fsFileType::Fifo => FileKind::Pipe,
        F2fsFileType::CharacterDevice => FileKind::CharDevice,
        F2fsFileType::BlockDevice => FileKind::BlockDevice,
        F2fsFileType::Socket => FileKind::Socket,
        F2fsFileType::Unknown => return None,
    })
}

pub(super) fn of(inode: &F2fsInode) -> FsDetails {
    let mut details = FsDetails::default();
    details.kind = known(kind_of(inode.file_type()));
    details.mode = Detail::Known(inode.mode() & 0o7777);
    details.uid = Detail::Known(inode.uid());
    details.gid = Detail::Known(inode.gid());
    details.links = Detail::Known(inode.links().into());
    details.device = inode.device().map_or(Detail::Absent, |(major, minor)| {
        Detail::Known(DeviceNumber { major, minor })
    });
    details.file_id = Detail::Known(inode.number().into());
    details.changed = known(to_utc(inode.changed()));
    details
}

pub(super) fn volume(superblock: &F2fsSuperblock) -> Result<VolumeInfo, OutOfMemory> {
    let mut info = VolumeInfo::default();
    info.label = Detail::Known(try_to_string(superblock.volume_name())?);
    info.name_limit = Detail::Known(NameLimit {
        length: 255,
        unit: NameUnit::Byte,
    });
    info.case_rule = Detail::Known(if superblock.supports_casefold() {
        CaseRule::PerDirectory
    } else {
        CaseRule::Sensitive
    });
    info.attribute_names = Detail::Known(AttributeNames::Linux);
    let times = Detail::Known(nanosecond_times());
    info.created = if superblock.has_creation_time() {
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
    info.missing = VolumeFeatures::NAMED_STREAMS | VolumeFeatures::SECURITY_DESCRIPTORS;
    for (feature, has_it) in [
        (
            VolumeFeatures::COMPRESSION,
            superblock.supports_compression(),
        ),
        (VolumeFeatures::ENCRYPTION, superblock.supports_encryption()),
    ] {
        if has_it {
            info.features |= feature;
        } else {
            info.missing |= feature;
        }
    }
    Ok(info)
}

/// Returns whether Linux shows the attribute under `name`.
fn has_name(attribute: &F2fsXattr, name: &[u8]) -> bool {
    attribute
        .prefix()
        .and_then(|prefix| name.strip_prefix(prefix.as_bytes()))
        .is_some_and(|rest| rest == attribute.name())
}

impl<R: ReadAt> F2fsFormat<R> {
    pub(super) fn list_names(
        &self,
        directory: u32,
        path: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> FsResult<ListOutcome> {
        let mut attempt = Attempt::new();
        let flow = self.volume.list_dir(directory, from.to_raw(), |found| {
            let mut show = || -> FsResult<ControlFlow<()>> {
                let name = text(found.name())?;
                let mut entry = ListEntry::new(&name, ListPosition::from_raw(found.next()));
                entry.file_id = Some(found.inode().into());
                entry.kind = kind_of(found.file_type());
                entry.flags = link_flags(found.file_type() == F2fsFileType::SymbolicLink);
                if detail == ListDetail::Names {
                    return Ok(visit(&entry));
                }
                let (metadata, flags) = self.describe(found.inode(), found.file_type())?;
                entry.flags = flags;
                entry.metadata = Some(&metadata);
                Ok(visit(&entry))
            };
            attempt.step(show())
        });
        let flow = flow.at(path)?;
        attempt.finish(flow)
    }

    pub(super) fn list_xattrs(
        &self,
        inode: u32,
        path: &str,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        for attribute in self.volume.xattrs(inode).at(path)? {
            // Linux shows no others.
            let Some(prefix) = attribute.prefix() else {
                continue;
            };
            let name = crate::posix::joined(prefix, attribute.name())?;
            let entry = AttributeEntry {
                name: &name,
                size: attribute.value().len() as u64,
            };
            if visit(&entry).is_break() {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn read_xattr(
        &self,
        inode: u32,
        path: &str,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        let attributes = self.volume.xattrs(inode).at(path)?;
        let found = attributes.iter().find(|found| has_name(found, name));
        Ok(found.map(|found| copy_from(found.value(), offset, buffer)))
    }
}
