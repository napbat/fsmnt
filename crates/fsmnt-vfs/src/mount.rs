//! What a mount backend needs to know about a volume.

use crate::{FsError, FsResult, TargetFilesystem};
use alloc::string::String;

/// Whether programs can change a mounted volume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MountAccess {
    /// The backend refuses each change.
    #[default]
    ReadOnly,
    /// The backend sends each change to [`TargetFilesystem::writer`].
    ReadWrite,
}

/// The labels, the size and the access of a mounted volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountConfig {
    /// Filesystem type label, for example `ntfs`.
    pub fsname: String,
    /// Volume label that the file manager shows.
    pub volname: String,
    /// Size of the volume in bytes. Zero stands for the size that
    /// [`TargetFilesystem::total_size`] gives.
    pub total_bytes: u64,
    /// Whether programs can change the volume.
    pub access: MountAccess,
}

impl MountConfig {
    /// Describe a read-only volume whose size comes from the filesystem.
    pub fn new(fsname: impl Into<String>, volname: impl Into<String>) -> Self {
        Self {
            fsname: fsname.into(),
            volname: volname.into(),
            ..Self::default()
        }
    }

    /// Set the size of the volume in bytes.
    #[must_use]
    pub const fn with_total_bytes(mut self, total_bytes: u64) -> Self {
        self.total_bytes = total_bytes;
        self
    }

    /// Set whether programs can change the volume.
    #[must_use]
    pub const fn with_access(mut self, access: MountAccess) -> Self {
        self.access = access;
        self
    }

    /// Return whether the backend must accept changes.
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        matches!(self.access, MountAccess::ReadWrite)
    }

    /// Check that `fs` can give the access that this mount asks for.
    ///
    /// A backend calls this before it creates the volume, so that a read-write
    /// request never becomes a read-only mount without a message.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] for a read-write mount of a filesystem
    /// without a [`writer`](TargetFilesystem::writer).
    pub fn check_access(&self, fs: &mut dyn TargetFilesystem) -> FsResult<()> {
        if self.is_writable() && fs.writer().is_none() {
            return Err(FsError::Unsupported("mount this filesystem read-write"));
        }
        Ok(())
    }
}
