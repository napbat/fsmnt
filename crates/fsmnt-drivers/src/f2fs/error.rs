//! Why an F2FS volume does not open.

use fs_f2fs::F2fsError;
use fsmnt_vfs::FsError;

/// Why an F2FS volume does not open, apart from the errors that the parser finds.
///
/// It is the value of an [`FsError::Format`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum F2fsOpenError {
    /// A supplied fscrypt key cannot be a master key.
    #[error("fscrypt key #{position}: {source}")]
    FscryptKey {
        /// The place of the key in the list of the caller, from 1.
        position: usize,
        /// What is wrong with the key.
        source: F2fsError,
    },

    /// The caller gave more devices than the volume has.
    #[error("the F2FS volume has {expected} device(s), but {given} were given")]
    TooManyDevices {
        /// The number of devices in the superblock.
        expected: usize,
        /// The number of devices that the caller gave.
        given: usize,
    },
}

impl From<F2fsOpenError> for FsError {
    fn from(error: F2fsOpenError) -> Self {
        match error {
            F2fsOpenError::FscryptKey {
                source: F2fsError::OutOfMemory,
                ..
            } => Self::OutOfMemory,
            error => Self::format(error),
        }
    }
}
