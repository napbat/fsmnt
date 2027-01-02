//! Why the tree that an fstab describes could not be put together.

use std::num::ParseIntError;

use fsmnt_device::HostDriveError;
use fsmnt_vfs::{FsError, FstabParseError, FstabSource};

use crate::{OpenDeviceError, OpenImageError};

/// Why a filesystem with the child mounts of its fstab could not be opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FstabError {
    /// The root filesystem on a drive could not be opened.
    #[error(transparent)]
    Device(#[from] OpenDeviceError),
    /// The image, its partitions or its root filesystem could not be opened.
    #[error(transparent)]
    Image(#[from] OpenImageError),
    /// The drives of the computer could not be listed.
    #[error(transparent)]
    Drives(#[from] HostDriveError),
    /// The fstab could not be read from the root filesystem.
    #[error(transparent)]
    Read(#[from] FsError),
    /// The fstab is not valid.
    #[error(transparent)]
    Parse(#[from] FstabParseError),
    /// The file is too large for an fstab.
    #[error("{path} is too large for an fstab ({size} bytes)")]
    TooLarge {
        /// The path of the fstab.
        path: String,
        /// The size of the file.
        size: u64,
    },
    /// The fstab names the UUID of the root, which the filesystem does not tell.
    #[error("the selected root filesystem does not expose a UUID")]
    RootWithoutUuid,
    /// The fstab belongs to another root filesystem.
    #[error("fstab root UUID {expected:?} does not match opened filesystem UUID {actual:?}")]
    OtherRoot {
        /// The UUID in the fstab.
        expected: String,
        /// The UUID of the filesystem that is open.
        actual: String,
    },
    /// A child mount failed, and its entry has no `nofail`.
    #[error("failed to attach fstab mount {mount_point}: {source}")]
    Mount {
        /// The mount point in the fstab.
        mount_point: String,
        /// Why the mount failed.
        #[source]
        source: Box<FstabMountError>,
    },
}

/// Why one entry of an fstab could not be mounted.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FstabMountError {
    /// The entry names its source in a way that cannot be looked up.
    #[error("source {0:?} is not yet resolvable on this host")]
    UnsupportedSource(FstabSource),
    /// No volume has the UUID.
    #[error("filesystem UUID {0:?} was not found")]
    UuidNotFound(String),
    /// The `subvolid` option is not a number.
    #[error("invalid subvolume identifier {value:?}: {source}")]
    SubvolumeId {
        /// The value of the option.
        value: String,
        /// Why it is not a number.
        #[source]
        source: ParseIntError,
    },
    /// The filesystem on a drive could not be opened.
    #[error(transparent)]
    Device(#[from] OpenDeviceError),
    /// The filesystem in the image could not be opened.
    #[error(transparent)]
    Image(#[from] OpenImageError),
    /// The filesystem could not be attached at the mount point.
    #[error(transparent)]
    Attach(#[from] FsError),
}
