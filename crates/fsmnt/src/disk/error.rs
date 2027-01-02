//! Why a disk or a volume could not be used.

use std::error::Error;
use std::io;
use std::path::PathBuf;

use fsmnt_device::{AssemblyError, DeviceSetError, HostDriveError, HostDriveId, SectorError};
use fsmnt_drivers::VolumeError;
use fsmnt_image::ImageOpenError;
use fsmnt_vfs::{FsError, FsErrorKind};

use crate::{DriveLayoutError, OpenDeviceError, OpenImageError};

/// Why a [`Disk`](crate::Disk) or a [`Volume`](crate::Volume) could not be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiskError {
    /// The system does not give access to a drive, or does not know it.
    #[error(transparent)]
    Drive(#[from] HostDriveError),
    /// The partition table of a drive could not be read.
    #[error(transparent)]
    Layout(#[from] DriveLayoutError),
    /// The image could not be read, or it has no filesystem there.
    #[error(transparent)]
    Image(#[from] OpenImageError),
    /// The image file could not be opened.
    #[error(transparent)]
    Container(#[from] ImageOpenError),
    /// Access to the bytes of a drive or an image failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The sectors of a drive do not fit its length.
    #[error(transparent)]
    Sectors(#[from] SectorError),
    /// The system does not tell the length of a drive.
    #[error("the length of {disk} is not known")]
    UnknownLength {
        /// The drive.
        disk: String,
    },
    /// The disk has no partition with this index.
    #[error("{disk} has no partition {index}")]
    NoPartition {
        /// The drive or the image.
        disk: String,
        /// The index that the caller asked for.
        index: usize,
    },
    /// No volume on a drive that could be read holds the path.
    #[error(
        "no drive that this process can read holds {path:?}{}",
        unread_drives(unread)
    )]
    NoVolume {
        /// The path that the caller asked for.
        path: PathBuf,
        /// The drives whose partitions could not be read. The path can be on one
        /// of them.
        unread: Vec<HostDriveId>,
    },
    /// The library does not write to a drive, only to an image.
    #[error("fsmnt does not write to {disk}")]
    ReadOnlyDrive {
        /// The drive.
        disk: String,
    },
    /// The members of a volume do not fit together.
    #[error(transparent)]
    Members(#[from] DeviceSetError),
    /// The name does not select one volume of a volume manager.
    #[error(transparent)]
    SelectVolume(#[from] SelectVolumeError),
    /// A volume on several disks cannot be put together.
    #[error(transparent)]
    Assembly(#[from] AssemblyError),
    /// No driver could open the filesystem.
    #[error(transparent)]
    Filesystem(#[from] FsError),
    /// The filesystem of a drive could not be opened.
    #[error(transparent)]
    Device(#[from] OpenDeviceError),
}

/// Why [`ManagedVolumes::by_name`](crate::ManagedVolumes::by_name) gives no volume.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SelectVolumeError {
    /// No volume has the name.
    #[error("no volume has the name {name}{}", known_names(known))]
    NotFound {
        /// The name that the caller asked for.
        name: String,
        /// The names of the volumes that can be read. A volume without a name has its
        /// identifier here.
        known: Vec<String>,
    },
    /// More than one volume has the name.
    #[error("more than one volume has the name {name}: {}", ids.join(", "))]
    Ambiguous {
        /// The name that the caller asked for.
        name: String,
        /// The identifiers of these volumes, which also select them.
        ids: Vec<String>,
    },
    /// The volume exists, but it cannot be read.
    #[error("{name} cannot be read: {reason}")]
    Unreadable {
        /// The name that the caller asked for.
        name: String,
        /// The error of the parser.
        reason: VolumeError,
    },
}

fn known_names(known: &[String]) -> String {
    if known.is_empty() {
        "; there are no volumes".to_owned()
    } else {
        format!("; the volumes are {}", known.join(", "))
    }
}

impl DiskError {
    /// Returns whether the process has no right to read a drive or a file.
    ///
    /// A program can then ask for more rights, or for `fsmnt-proxy-server`.
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        is_access_denied(self)
    }
}

fn unread_drives(drives: &[HostDriveId]) -> String {
    if drives.is_empty() {
        return String::new();
    }
    let names: Vec<_> = drives.iter().map(ToString::to_string).collect();
    format!(" (could not read drive {})", names.join(", "))
}

fn is_access_denied(error: &(dyn Error + 'static)) -> bool {
    // The source of a transparent error is the source of the error in it, so a
    // walk along the sources alone does not see that one.
    let inner: Option<&(dyn Error + 'static)> = match error.downcast_ref() {
        Some(DiskError::Drive(inner)) => Some(inner),
        Some(DiskError::Layout(inner)) => Some(inner),
        Some(DiskError::Io(inner)) => Some(inner),
        Some(DiskError::Filesystem(inner)) => Some(inner),
        Some(DiskError::Device(inner)) => Some(inner),
        _ => match error.downcast_ref() {
            Some(OpenDeviceError::Drive(inner)) => Some(inner),
            Some(OpenDeviceError::Layout(inner)) => Some(inner),
            Some(OpenDeviceError::Io(inner)) => Some(inner),
            Some(OpenDeviceError::Filesystem(inner)) => Some(inner),
            _ => match error.downcast_ref() {
                Some(DriveLayoutError::Drive(inner)) => Some(inner),
                _ => None,
            },
        },
    };
    if let Some(inner) = inner {
        return is_access_denied(inner);
    }
    matches!(error.downcast_ref(), Some(HostDriveError::AccessDenied))
        || error
            .downcast_ref::<FsError>()
            .is_some_and(|error| error.kind() == FsErrorKind::PermissionDenied)
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        || error.source().is_some_and(is_access_denied)
}
