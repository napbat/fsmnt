//! Why a disk or a volume could not be used.

use std::error::Error;
use std::io;
use std::path::PathBuf;

use fsmnt_device::{AssemblyError, DeviceSetError, HostDriveError};
use fsmnt_image::ImageOpenError;
use fsmnt_vfs::FsError;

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
    /// The disk has no partition with this index.
    #[error("{disk} has no partition {index}")]
    NoPartition {
        /// The drive or the image.
        disk: String,
        /// The index that the caller asked for.
        index: usize,
    },
    /// No partition of an accessible drive holds the path.
    #[error("no drive that this process can read holds {path:?}")]
    NoVolume {
        /// The path that the caller asked for.
        path: PathBuf,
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

impl DiskError {
    /// Returns whether the process has no right to read a drive or a file.
    ///
    /// A program can then ask for more rights, or for `fsmnt-proxy-server`.
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        is_access_denied(self)
    }
}

fn is_access_denied(error: &(dyn Error + 'static)) -> bool {
    // The source of a transparent error is the source of the error in it, so a
    // walk along the sources alone does not see that one.
    match error.downcast_ref() {
        Some(DiskError::Drive(inner)) => return is_access_denied(inner),
        Some(DiskError::Layout(inner)) => return is_access_denied(inner),
        Some(DiskError::Io(inner)) => return is_access_denied(inner),
        Some(DiskError::Filesystem(inner)) => return is_access_denied(inner),
        _ => {}
    }
    if let Some(DriveLayoutError::Drive(inner)) = error.downcast_ref() {
        return is_access_denied(inner);
    }
    matches!(error.downcast_ref(), Some(HostDriveError::AccessDenied))
        || matches!(error.downcast_ref(), Some(FsError::PermissionDenied(_)))
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        || error.source().is_some_and(is_access_denied)
}
