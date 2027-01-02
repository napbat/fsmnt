//! The facts of an inode, and what the format can store.

use chrono::DateTime;
use fs_qnx6::{Qnx6FileType, Qnx6Inode};
use fsmnt_vfs::{
    CaseRule, Detail, FileKind, FsDetails, NameLimit, NameUnit, TimeRule, VolumeFeatures,
    VolumeInfo,
};

use super::timestamp;
use crate::posix::known;

const fn kind_of(file_type: Qnx6FileType) -> Option<FileKind> {
    Some(match file_type {
        Qnx6FileType::Regular => FileKind::File,
        Qnx6FileType::Directory => FileKind::Directory,
        Qnx6FileType::SymbolicLink => FileKind::Symlink,
        Qnx6FileType::Fifo => FileKind::Pipe,
        Qnx6FileType::Socket => FileKind::Socket,
        Qnx6FileType::CharacterDevice => FileKind::CharDevice,
        Qnx6FileType::BlockDevice => FileKind::BlockDevice,
        Qnx6FileType::Unknown => return None,
    })
}

/// The number of a device stays unknown, because nobody described its place.
pub(super) fn of(inode: &Qnx6Inode) -> FsDetails {
    let kind = kind_of(inode.file_type());
    let mut details = FsDetails::default();
    details.kind = known(kind);
    details.mode = Detail::Known(inode.permissions());
    details.uid = Detail::Known(inode.uid());
    details.gid = Detail::Known(inode.gid());
    details.links = Detail::Known(inode.link_count().into());
    if !matches!(kind, Some(FileKind::CharDevice | FileKind::BlockDevice)) {
        details.device = Detail::Absent;
    }
    details.file_id = Detail::Known(inode.number().into());
    details.changed = known(timestamp(inode.changed_time()));
    details
}

pub(super) fn volume() -> VolumeInfo {
    let times = known(timestamp(u32::MAX).map(|last| TimeRule {
        resolution: 1_000_000_000,
        first: DateTime::UNIX_EPOCH,
        last,
    }));
    let mut info = VolumeInfo::default();
    info.label = Detail::Absent;
    info.name_limit = Detail::Known(NameLimit {
        length: 510,
        unit: NameUnit::Byte,
    });
    info.case_rule = Detail::Known(CaseRule::Sensitive);
    info.attribute_names = Detail::Absent;
    info.created = times;
    info.modified = times;
    info.accessed = times;
    info.changed = times;
    info.features = VolumeFeatures::HARD_LINKS
        | VolumeFeatures::SYMLINKS
        | VolumeFeatures::SPECIAL_FILES
        | VolumeFeatures::OWNERS;
    info.missing = VolumeFeatures::EXTENDED_ATTRIBUTES
        | VolumeFeatures::POSIX_ACLS
        | VolumeFeatures::NAMED_STREAMS
        | VolumeFeatures::SECURITY_DESCRIPTORS
        | VolumeFeatures::COMPRESSION
        | VolumeFeatures::ENCRYPTION;
    info
}
