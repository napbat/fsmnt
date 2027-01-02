//! What a filesystem can store, and its name.

use alloc::string::String;

use chrono::{DateTime, Utc};

use crate::Detail;

/// How a directory compares names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CaseRule {
    /// `a` and `A` are two files.
    Sensitive,
    /// `a` and `A` are one file, and its name keeps its form.
    Insensitive,
    /// Each directory has its own rule.
    PerDirectory,
}

/// The unit that a filesystem counts a name in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameUnit {
    /// The bytes of the name in the encoding of the volume, which is UTF-8 on Linux.
    Byte,
    /// The code units of the name in UTF-16.
    Utf16,
}

/// The longest name of one file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameLimit {
    /// The length.
    pub length: u32,
    /// The unit of the length.
    pub unit: NameUnit,
}

/// The form of the names of extended attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AttributeNames {
    /// The full names of Linux, with their class: `user.comment`, `security.selinux`.
    Linux,
    /// Names without a class, as NTFS and macOS have them. A mount on Linux adds `user.`.
    Plain,
}

/// The times that a filesystem can store for one field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeRule {
    /// The step between two times in nanoseconds. A write rounds down.
    pub resolution: u64,
    /// The first time.
    pub first: DateTime<Utc>,
    /// The last time. A write of a time outside the range stores the nearest one.
    pub last: DateTime<Utc>,
}

bitflags::bitflags! {
    /// What a filesystem can store.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct VolumeFeatures: u32 {
        /// Several names for one file.
        const HARD_LINKS = 0x0001;
        /// Symbolic links.
        const SYMLINKS = 0x0002;
        /// Pipes, sockets and devices.
        const SPECIAL_FILES = 0x0004;
        /// The owner, the group and the rights of Unix.
        const OWNERS = 0x0008;
        /// Extended attributes.
        const EXTENDED_ATTRIBUTES = 0x0010;
        /// The access lists of POSIX, as the extended attributes
        /// `system.posix_acl_access` and `system.posix_acl_default`.
        const POSIX_ACLS = 0x0020;
        /// Named streams.
        const NAMED_STREAMS = 0x0040;
        /// Security descriptors of Windows.
        const SECURITY_DESCRIPTORS = 0x0080;
        /// Files with holes that need no space.
        const SPARSE_FILES = 0x0100;
        /// Files that the filesystem compresses.
        const COMPRESSION = 0x0200;
        /// Files that the filesystem encrypts.
        const ENCRYPTION = 0x0400;
        /// A [`ListPosition`](crate::ListPosition) is valid for each open of the directory.
        const STABLE_POSITIONS = 0x0800;
        /// Two files never have the same [`FsDetails::file_id`](crate::FsDetails::file_id),
        /// also if they are in different parts of the tree, such as two subvolumes. So two
        /// names with the same identifier are hard links of one file. A mount sends the
        /// requests for both names to one of them, so a wrong promise damages files.
        const UNIQUE_FILE_IDS = 0x1000;
    }
}

/// The name and the limits of a volume.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct VolumeInfo {
    /// The label. It is an empty text if the format has one, but the volume does not.
    pub label: Detail<String>,
    /// The longest name.
    pub name_limit: Detail<NameLimit>,
    /// How names compare.
    pub case_rule: Detail<CaseRule>,
    /// The form of the names of extended attributes.
    pub attribute_names: Detail<AttributeNames>,
    /// The rule for the creation time.
    pub created: Detail<TimeRule>,
    /// The rule for the time of the last change of the content.
    pub modified: Detail<TimeRule>,
    /// The rule for the time of the last access.
    pub accessed: Detail<TimeRule>,
    /// The rule for the time of the last change of the metadata.
    pub changed: Detail<TimeRule>,
    /// The features that the volume has, and that this library gives.
    pub features: VolumeFeatures,
    /// The features that the volume does not have. A feature in neither set is one that this
    /// library does not know about.
    pub missing: VolumeFeatures,
}

impl VolumeInfo {
    /// Returns whether the volume has a feature: `None` if this library does not tell.
    #[must_use]
    pub const fn has(&self, feature: VolumeFeatures) -> Option<bool> {
        if self.features.contains(feature) {
            Some(true)
        } else if self.missing.intersects(feature) {
            Some(false)
        } else {
            None
        }
    }
}
