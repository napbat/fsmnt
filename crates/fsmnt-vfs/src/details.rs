//! What only some filesystems know about a file.

use chrono::{DateTime, Utc};

use crate::{FsMetadata, MetadataChange, OpenedDirectory, OpenedFile, OpenedTarget};

/// The file of an operation: a path, or something open.
///
/// An open file can have another name by now, or none. So use the handle if there is one.
///
/// A path names the entry itself. If it is a symbolic link, the operation is about the
/// link and not about its target.
#[derive(Clone, Copy, Debug)]
pub enum FileRef<'a> {
    /// A path, as in [`TargetFilesystem`](crate::TargetFilesystem).
    Path(&'a str),
    /// An open file.
    File(&'a OpenedFile),
    /// An open directory.
    Directory(&'a OpenedDirectory),
}

impl<'a> FileRef<'a> {
    /// Returns the path, or the path at the open.
    #[must_use]
    pub fn path(self) -> &'a str {
        match self {
            Self::Path(path) => path,
            Self::File(file) => file.path(),
            Self::Directory(directory) => directory.path(),
        }
    }
}

impl<'a> From<&'a str> for FileRef<'a> {
    fn from(path: &'a str) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a OpenedFile> for FileRef<'a> {
    fn from(file: &'a OpenedFile) -> Self {
        Self::File(file)
    }
}

impl<'a> From<&'a OpenedDirectory> for FileRef<'a> {
    fn from(directory: &'a OpenedDirectory) -> Self {
        Self::Directory(directory)
    }
}

impl<'a> From<&'a OpenedTarget> for FileRef<'a> {
    fn from(target: &'a OpenedTarget) -> Self {
        match target {
            OpenedTarget::File(file) => Self::File(file),
            OpenedTarget::Directory(directory) => Self::Directory(directory),
        }
    }
}

/// A fact that a filesystem can have or not have.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Detail<T> {
    /// This library does not tell. It does not read the fact from this format, or nobody
    /// asked for it.
    #[default]
    Unknown,
    /// There is no such fact: the format has no place for it, or this file does not have it.
    /// An example is the owner of a file on FAT, or the device number of a directory.
    Absent,
    /// The fact.
    Known(T),
}

impl<T> Detail<T> {
    /// Returns the fact, without the reason why it is not there.
    #[must_use]
    pub fn known(self) -> Option<T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown | Self::Absent => None,
        }
    }
}

/// The type of a file.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum FileKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A named pipe.
    Pipe,
    /// A socket.
    Socket,
    /// A device that gives characters.
    CharDevice,
    /// A device that gives blocks.
    BlockDevice,
}

impl FileKind {
    /// Returns the type if the metadata is enough. An entry that is no directory and no
    /// link can still be a pipe, so the result is then `None`.
    #[must_use]
    pub const fn from_metadata(metadata: &FsMetadata) -> Option<Self> {
        if metadata.is_symlink {
            Some(Self::Symlink)
        } else if metadata.is_dir {
            Some(Self::Directory)
        } else {
            None
        }
    }

    /// Returns whether the file is a pipe, a socket or a device. It has no content, and a
    /// read of it is a mistake.
    #[must_use]
    pub const fn is_special(self) -> bool {
        matches!(
            self,
            Self::Pipe | Self::Socket | Self::CharDevice | Self::BlockDevice
        )
    }
}

/// The number of a device.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct DeviceNumber {
    /// The driver.
    pub major: u32,
    /// The device of the driver.
    pub minor: u32,
}

bitflags::bitflags! {
    /// The facts that a program wants from
    /// [`details`](crate::TargetFilesystem::details).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct DetailMask: u32 {
        /// [`FsDetails::kind`].
        const KIND = 0x01;
        /// [`FsDetails::mode`].
        const MODE = 0x02;
        /// [`FsDetails::uid`] and [`FsDetails::gid`].
        const OWNER = 0x04;
        /// [`FsDetails::links`].
        const LINKS = 0x08;
        /// [`FsDetails::device`].
        const DEVICE = 0x10;
        /// [`FsDetails::file_id`].
        const FILE_ID = 0x20;
        /// [`FsDetails::changed`].
        const CHANGED = 0x40;
    }
}

/// The facts about a file that [`FsMetadata`] does not have.
///
/// [`Detail::Unknown`] and [`Detail::Absent`] are different answers. A mount can show a
/// default owner for both, but a copy of the volume must report the first one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct FsDetails {
    /// The type of the file.
    pub kind: Detail<FileKind>,
    /// The twelve bits of the rights, as `chmod` takes them. The type is not in it.
    pub mode: Detail<u16>,
    /// The number of the owner.
    pub uid: Detail<u32>,
    /// The number of the group.
    pub gid: Detail<u32>,
    /// The number of names that the file has.
    pub links: Detail<u64>,
    /// The number of the device that the file stands for.
    pub device: Detail<DeviceNumber>,
    /// The identifier of the file on the volume, as in
    /// [`FsEntry::file_id`](crate::FsEntry::file_id).
    pub file_id: Detail<u64>,
    /// When the metadata changed the last time (`ctime`, and `ChangeTime` of NTFS).
    pub changed: Detail<DateTime<Utc>>,
}

/// The facts to change. `None` keeps a value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DetailChange {
    /// The twelve bits of the rights. Other bits are an invalid argument.
    pub mode: Option<u16>,
    /// The number of the owner.
    pub uid: Option<u32>,
    /// The number of the group.
    pub gid: Option<u32>,
}

/// What a new entry is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NewKind<'a> {
    /// An empty regular file.
    File,
    /// An empty directory.
    Directory,
    /// A symbolic link.
    Symlink {
        /// Where the link leads. The filesystem stores it as it is.
        target: &'a [u8],
        /// Whether the target is a directory. Only Windows makes a difference.
        is_dir: bool,
    },
    /// A named pipe.
    Pipe,
    /// A socket.
    Socket,
    /// A device that gives characters.
    CharDevice(DeviceNumber),
    /// A device that gives blocks.
    BlockDevice(DeviceNumber),
}

/// A new entry with its attributes, so that no program sees it without them.
#[derive(Clone, Copy, Debug)]
pub struct NewEntry<'a> {
    /// What to make.
    pub kind: NewKind<'a>,
    /// The owner and the rights.
    pub details: DetailChange,
    /// The times and the attributes of Windows.
    pub metadata: MetadataChange,
    /// The security descriptor, as in
    /// [`set_security_descriptor`](crate::WritableFilesystem::set_security_descriptor).
    pub security: Option<&'a [u8]>,
}

impl<'a> NewEntry<'a> {
    /// Makes an entry with the default attributes of the filesystem.
    #[must_use]
    pub fn new(kind: NewKind<'a>) -> Self {
        Self {
            kind,
            details: DetailChange::default(),
            metadata: MetadataChange::default(),
            security: None,
        }
    }

    /// Returns whether the entry states no attribute.
    #[must_use]
    pub fn has_defaults(&self) -> bool {
        self.details == DetailChange::default()
            && self.metadata == MetadataChange::default()
            && self.security.is_none()
    }
}
