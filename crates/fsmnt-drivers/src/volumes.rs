//! Finds the volumes that a volume manager puts together from several disks.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use fsmnt_device::ManagedVolume;
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, Shared};
use tracing::debug;

/// The software that made a [`FoundVolume`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum VolumeManager {
    /// The volume manager LVM2 of Linux.
    LinuxLvm,
    /// The software RAID of Linux.
    LinuxMd,
    /// The dynamic disks of Windows.
    WindowsLdm,
    /// The storage pools of Windows (Storage Spaces).
    WindowsStorageSpaces,
}

impl fmt::Display for VolumeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::LinuxLvm => "LVM",
            Self::LinuxMd => "md",
            Self::WindowsLdm => "LDM",
            Self::WindowsStorageSpaces => "Spaces",
        })
    }
}

/// What a [`VolumeSource`] is. It decides which metadata can be on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    /// A whole disk with a partition table. The metadata at its end can belong
    /// to its last partition, so only managers of whole disks look at it.
    PartitionedDisk,
    /// A partition, a disk without a partition table, or another volume.
    Plain,
}

/// Bytes that can be a part of a volume.
#[derive(Clone, Copy)]
pub struct VolumeSource<'r> {
    /// The bytes.
    pub reader: &'r dyn ReadAt,
    /// Their length.
    pub length: u64,
    /// The logical sector size of the disk.
    pub sector_size: u32,
    /// What the bytes are.
    pub kind: SourceKind,
}

impl fmt::Debug for VolumeSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeSource")
            .field("length", &self.length)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// A volume, and who made it.
#[derive(Clone, Debug)]
pub struct FoundVolume {
    /// The volume manager.
    pub manager: VolumeManager,
    /// The volume. The members of its map are indexes of the sources.
    ///
    /// It can have a partition table, as a disk does. A virtual disk of Storage Spaces
    /// usually has one.
    pub volume: ManagedVolume,
    /// The size of a logical sector, in which a partition table on the volume counts.
    pub sector_size: u32,
}

/// Why a volume cannot be read: the error of the parser of its volume manager.
///
/// The parser error is its [`source`](Error::source), for a downcast.
#[derive(Clone)]
pub struct VolumeError(Shared<Box<dyn Error + Send + Sync>>);

impl VolumeError {
    #[cfg(any(
        feature = "ldm",
        feature = "lvm",
        feature = "md",
        feature = "storage-spaces"
    ))]
    fn try_new(error: impl Error + Send + Sync + 'static) -> Result<Self, OutOfMemory> {
        let error: Box<dyn Error + Send + Sync> = fsmnt_parser_core::memory::try_box(error)?;
        Shared::try_new(error).map(Self)
    }
}

impl fmt::Debug for VolumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self.0, f)
    }
}

impl fmt::Display for VolumeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self.0, f)
    }
}

impl Error for VolumeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&**self.0)
    }
}

/// A volume that exists, but that cannot be read.
#[derive(Clone, Debug)]
pub struct UnreadableVolume {
    /// The volume manager.
    pub manager: VolumeManager,
    /// The name, or the group if the whole group cannot be read.
    pub name: String,
    /// The error of the parser.
    pub reason: VolumeError,
}

/// The result of [`find_volumes`].
#[derive(Clone, Debug, Default)]
pub struct FoundVolumes {
    /// The volumes that have a map. A member of one can be missing.
    pub volumes: Vec<FoundVolume>,
    /// The other ones.
    pub unreadable: Vec<UnreadableVolume>,
}

/// Looks for the metadata of each volume manager on `sources`.
///
/// A source without metadata is normal. Damaged metadata gives an entry in
/// [`FoundVolumes::unreadable`] and does not hide the other volumes. The cargo
/// features `md`, `lvm`, `ldm` and `storage-spaces` select the volume managers.
///
/// A volume whose newest data can be missing or uncertain gives a warning in the log.
///
/// # Errors
///
/// Returns an error if an allocation fails.
pub fn find_volumes(sources: &[VolumeSource<'_>]) -> Result<FoundVolumes, OutOfMemory> {
    let mut found = FoundVolumes::default();
    for find in MANAGERS {
        find(sources, &mut found)?;
    }
    debug!(
        volumes = found.volumes.len(),
        unreadable = found.unreadable.len(),
        "looked for volume managers"
    );
    Ok(found)
}

/// Looks for the volumes of one manager.
type Find = fn(&[VolumeSource<'_>], &mut FoundVolumes) -> Result<(), OutOfMemory>;

const MANAGERS: &[Find] = &[
    #[cfg(feature = "md")]
    managers::find::<managers::Md>,
    #[cfg(feature = "lvm")]
    managers::find::<managers::Lvm>,
    #[cfg(feature = "ldm")]
    managers::find::<managers::Ldm>,
    #[cfg(feature = "storage-spaces")]
    managers::find::<managers::StorageSpaces>,
];

#[cfg(any(
    feature = "ldm",
    feature = "lvm",
    feature = "md",
    feature = "storage-spaces"
))]
mod managers;
