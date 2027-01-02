//! The backend for a system without FUSE and without Dokan.

use fsmnt_vfs::{MountConfig, TargetFilesystem};

use crate::MountError;

pub(crate) fn mount(
    _fs: Box<dyn TargetFilesystem>,
    _mountpoint: &str,
    _config: &MountConfig,
    _on_mount: impl FnOnce(),
) -> Result<(), MountError> {
    Err(MountError::UnsupportedPlatform)
}

pub(crate) fn unmount(_mountpoint: &str) -> Result<(), MountError> {
    Err(MountError::UnsupportedPlatform)
}

pub(crate) fn is_mounted(_mountpoint: &str) -> bool {
    false
}
