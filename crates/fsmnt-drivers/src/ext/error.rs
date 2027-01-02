//! Why an ext volume does not open.

use core::fmt;

use fs_ext::ExtError;
use fsmnt_vfs::FsError;

use super::EXT4_ROOT_INO;

/// Why an ext volume does not open, apart from the errors that the parser
/// itself finds in the superblock.
///
/// It is the value of an [`FsError::Format`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExtOpenError {
    /// The volume is dirty, and the replay of its journal failed.
    ///
    /// A missing, truncated or damaged journal is the common cause. The view
    /// without a replay is then still readable.
    #[error(
        "{stage} failed: {source}; retry with --no-journal-replay to present the on-disk state"
    )]
    Replay {
        /// The step that failed.
        stage: &'static str,
        /// The error of the parser.
        source: ExtError,
    },

    /// The volume has changes that only its journal knows, so nobody can write to it
    /// before a recovery.
    #[error(
        "{0}: the last program did not close the volume; allow a repair (--repair) to write the \
         changes in its journal to their places first"
    )]
    NeedsRepair(#[source] ExtError),

    /// The recovery before an open for writes failed.
    #[error("the repair of the volume failed: {source}; check it with e2fsck")]
    Repair {
        /// The error of the writer.
        source: ExtError,
    },

    /// The root inode is there, but it is no directory.
    #[error(
        "root inode {EXT4_ROOT_INO} is not a directory; the superblock at this offset does not \
         describe a usable filesystem (a backup superblock rather than the primary?)"
    )]
    RootNotADirectory,

    /// The root inode cannot be read.
    #[error(
        "root directory (inode {EXT4_ROOT_INO}) is unreadable: {0}; the superblock at this offset \
         does not describe a usable filesystem (a backup superblock rather than the primary?)"
    )]
    RootUnreadable(#[source] ExtError),

    /// The blocks of the root directory cannot be read.
    #[error(
        "root directory cannot be listed: {0}; the volume is not usable from this source \
         (truncated image, or a superblock that is not the primary?)"
    )]
    RootNotListable(#[source] FsError),

    /// The caller asked for the backup superblock of block group 0.
    #[error(
        "block group 0 holds the primary superblock, not a backup copy; omit the backup \
         superblock selector to open from the primary"
    )]
    PrimaryIsNoBackup,

    /// The block group has no usable backup superblock.
    #[error(
        "no ext backup superblock for block group {group} was found; with sparse_super only \
         groups 1, 3, 5, 7, 9, 25, 27, 49, 81, … keep one, and a copy that is itself damaged or \
         past the end of a truncated image cannot be used"
    )]
    NoBackup {
        /// The block group that the caller asked for.
        group: u32,
    },

    /// A supplied fscrypt key cannot be a master key.
    #[error("fscrypt key #{position}: {}", KeyFault(.source))]
    FscryptKey {
        /// The place of the key in the list of the caller, from 1.
        position: usize,
        /// What is wrong with the key.
        source: ExtError,
    },
}

/// `ExtError::InvalidFscryptPolicy` renders with an inode number, which has no
/// meaning for a key. The reason alone is the part that helps.
struct KeyFault<'e>(&'e ExtError);

impl fmt::Display for KeyFault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ExtError::InvalidFscryptPolicy { reason, .. } => write!(f, "{reason}"),
            other => other.fmt(f),
        }
    }
}

impl From<ExtOpenError> for FsError {
    fn from(error: ExtOpenError) -> Self {
        match error {
            // This says nothing about the volume.
            ExtOpenError::Replay {
                source: ExtError::OutOfMemory,
                ..
            }
            | ExtOpenError::Repair {
                source: ExtError::OutOfMemory,
            }
            | ExtOpenError::RootUnreadable(ExtError::OutOfMemory)
            | ExtOpenError::RootNotListable(Self::OutOfMemory)
            | ExtOpenError::FscryptKey {
                source: ExtError::OutOfMemory,
                ..
            } => Self::OutOfMemory,
            error => Self::format(error),
        }
    }
}
