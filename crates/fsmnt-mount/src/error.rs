//! Why the system did not mount or unmount a volume.

use std::error::Error;

use fsmnt_vfs::FsError;

/// The error of a backend. Its type depends on the system.
type BackendError = Box<dyn Error + Send + Sync>;

/// Why the system did not mount or unmount a volume. The
/// [source](std::error::Error::source) is the error of the backend.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MountError {
    /// The filesystem cannot give the access that the configuration asks for.
    #[error("{0}")]
    Access(#[source] FsError),
    /// A label of the configuration holds a NUL.
    #[error("the label {0:?} of the volume holds a NUL")]
    InvalidLabel(String),
    /// No volume can be at the mount point. On Unix it is a directory. On Windows
    /// it is a drive letter, or an empty directory on an NTFS volume.
    #[error("{mountpoint} cannot be a mount point: {source}")]
    InvalidMountPoint {
        /// The mount point of the caller.
        mountpoint: String,
        /// What is wrong with it.
        source: BackendError,
    },
    /// Another volume uses the mount point.
    #[error("another volume uses {mountpoint}: {source}")]
    MountPointInUse {
        /// The mount point of the caller.
        mountpoint: String,
        /// The error of the backend.
        source: BackendError,
    },
    /// The driver for the volume is not installed or does not run: `fuse` and
    /// `fusermount3` on Linux, macFUSE on macOS, and Dokany on Windows.
    #[error("the driver for mounts is not installed or does not run: {0}")]
    DriverMissing(#[source] BackendError),
    /// The driver has a version that this crate cannot use.
    #[error("the driver for mounts has an incompatible version: {0}")]
    DriverVersion(#[source] BackendError),
    /// The process has no right to mount a volume there.
    #[error("the system denied the mount: {0}")]
    PermissionDenied(#[source] BackendError),
    /// The process cannot handle the signals that end a mount, for example because
    /// another part of it does.
    #[error("cannot handle the signals that end the mount: {0}")]
    Signals(#[source] BackendError),
    /// The volume was there and is unmounted now, but its last changes are not stored.
    #[error("failed to store the last changes of the volume: {0}")]
    Flush(#[source] FsError),
    /// Nothing is mounted at the mount point.
    #[error("nothing is mounted at {mountpoint}")]
    NotMounted {
        /// The mount point of the caller.
        mountpoint: String,
        /// The error of the backend.
        source: BackendError,
    },
    /// The system does not unmount the volume, for example because a program uses
    /// it.
    #[error("failed to unmount {mountpoint}: {source}")]
    Refused {
        /// The mount point of the caller.
        mountpoint: String,
        /// The error of the backend.
        source: BackendError,
    },
    /// The mount failed for a reason that the backend does not tell apart.
    #[error("the mount failed: {0}")]
    Backend(#[source] BackendError),
    /// This system has no mount backend.
    #[cfg(not(any(unix, windows)))]
    #[error("fsmnt cannot mount volumes on this platform")]
    UnsupportedPlatform,
}
