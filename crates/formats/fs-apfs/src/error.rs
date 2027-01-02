//! Error and result types for `fs-apfs`.

use alloc::collections::TryReserveError;

use fsmnt_parser_core::error::{self as fse, ParserError};
use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_parser_core::sync::LockError;
use thiserror::Error;

use crate::io;

/// Central result type of `fs-apfs`.
pub type Result<T, E = ApfsError> = core::result::Result<T, E>;

/// Central error type of `fs-apfs`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApfsError {
    /// A container or volume superblock had an unexpected magic value.
    #[error("Invalid {structure} magic: expected {expected:#010x}, found {actual:#010x}")]
    InvalidMagic {
        /// The structure being parsed (e.g. `nx_superblock_t`).
        structure: &'static str,
        /// The magic value the structure should have carried.
        expected: u32,
        /// The magic value found on disk.
        actual: u32,
    },

    /// An object's stored Fletcher-64 checksum did not match its contents.
    #[error("Checksum mismatch for object at block {block}")]
    ChecksumMismatch {
        /// The physical block address of the object.
        block: u64,
    },

    /// The image uses an APFS feature this parser does not implement.
    #[error("Unsupported APFS feature: {0}")]
    Unsupported(&'static str),

    /// A buffer was too short to contain a fixed-size on-disk structure.
    #[error("Truncated {structure}: need {expected} bytes, got {actual}")]
    Truncated {
        /// The structure being parsed (e.g. `obj_phys_t`).
        structure: &'static str,
        /// The number of bytes the structure requires.
        expected: usize,
        /// The number of bytes actually available.
        actual: usize,
    },

    /// An on-disk structure was internally inconsistent.
    #[error("Malformed {structure}: {reason}")]
    Malformed {
        /// The structure being parsed (e.g. `btree_node_phys_t`).
        structure: &'static str,
        /// What was wrong with it.
        reason: &'static str,
    },

    /// A lookup did not find the requested item.
    #[error("{what} not found")]
    NotFound {
        /// What was being looked up (e.g. `object id`).
        what: &'static str,
    },

    /// A program stopped without closing the container. Its last checkpoint is complete.
    #[error("the APFS container was not closed; a repair goes on from its last checkpoint")]
    NotClosed,

    /// The name exists already.
    #[error("APFS entry already exists")]
    AlreadyExists,

    /// The directory has entries.
    #[error("APFS directory is not empty")]
    NotEmpty,

    /// A directory operation was for another object.
    #[error("APFS object is not a directory")]
    NotADirectory,

    /// A file operation was for a directory or a special file.
    #[error("APFS object is not a file")]
    NotAFile,

    /// A name is empty, too long, or has bytes that APFS does not permit.
    #[error("invalid APFS name")]
    InvalidName,

    /// The target of a symbolic link is missing, empty or too long.
    #[error("invalid target of an APFS symbolic link")]
    InvalidLinkTarget,

    /// A directory cannot move into itself.
    #[error("an APFS directory cannot move into itself")]
    MoveIntoItself,

    /// APFS needs this object, so nobody can remove or move it.
    #[error("the APFS object belongs to the system")]
    SystemObject,

    /// The object has as many names as its link counter can hold.
    #[error("the APFS file has too many links")]
    TooManyLinks,

    /// The container is full, or a value does not fit.
    #[error("no space is left in the APFS container")]
    NoSpace,

    /// A file cannot have this size.
    #[error("the APFS file is too large")]
    FileTooLarge,

    /// The handle belongs to another volume.
    #[error("unknown APFS handle")]
    UnknownHandle,

    /// The system gives no lock.
    #[error("no lock for the APFS volume: {0}")]
    Lock(LockError),

    /// The system has no memory for the operation.
    #[error("out of memory")]
    OutOfMemory,

    /// An I/O error surfaced from the underlying reader.
    #[error("I/O error: {0:?}")]
    Io(io::Error),
}

impl From<io::Error> for ApfsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<OutOfMemory> for ApfsError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<LockError> for ApfsError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => Self::OutOfMemory,
            LockError::NoSource => Self::Lock(error),
        }
    }
}

impl From<TryReserveError> for ApfsError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

impl ParserError for ApfsError {
    fn io_kind(&self) -> Option<fse::ErrorKind> {
        match self {
            Self::Io(error) => Some(fse::io_error_kind(error)),
            Self::OutOfMemory => Some(fse::ErrorKind::OutOfMemory),
            _ => None,
        }
    }

    fn byte_offset(&self) -> Option<u64> {
        None
    }
}

impl From<ApfsError> for io::Error {
    fn from(error: ApfsError) -> Self {
        match error {
            ApfsError::Io(error) => error,
            ApfsError::OutOfMemory => OutOfMemory.into(),
            #[cfg(feature = "std")]
            other => std::io::Error::other(other),
            #[cfg(not(feature = "std"))]
            _ => io::ErrorKind::Other.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_io_error_wraps_io_variant() {
        let io_err: io::Error = io::ErrorKind::InvalidInput.into();
        let apfs_err: ApfsError = io_err.into();
        match apfs_err {
            ApfsError::Io(error) => {
                assert_eq!(fse::io_error_kind(&error), io::ErrorKind::InvalidInput);
            }
            _ => panic!("expected ApfsError::Io"),
        }
    }

    #[test]
    fn into_io_error_unwraps_io_variant() {
        let original: io::Error = io::ErrorKind::InvalidData.into();
        let converted: io::Error = ApfsError::Io(original).into();
        assert_eq!(fse::io_error_kind(&converted), io::ErrorKind::InvalidData);
    }

    #[test]
    fn into_io_error_wraps_non_io_variant() {
        let converted: io::Error = ApfsError::Unsupported("fusion drives").into();
        assert_eq!(fse::io_error_kind(&converted), io::ErrorKind::Other);
    }

    #[test]
    fn io_kind_is_none_for_non_io_variant() {
        let err = ApfsError::Unsupported("snapshots");
        assert_eq!(ParserError::io_kind(&err), None);
    }

    #[test]
    fn io_kind_reports_underlying_kind() {
        let err = ApfsError::Io(io::ErrorKind::UnexpectedEof.into());
        assert_eq!(
            ParserError::io_kind(&err),
            Some(fse::ErrorKind::UnexpectedEof)
        );
    }

    #[test]
    fn byte_offset_is_always_none_for_apfs_errors() {
        // ApfsError variants do not carry byte positions today; the
        // `byte_offset` trait method must report None for every variant.
        // A mutant that hard-codes `Some(0)` / `Some(1)` is caught here.
        assert_eq!(ParserError::byte_offset(&ApfsError::Unsupported("x")), None);
        assert_eq!(
            ParserError::byte_offset(&ApfsError::Io(io::ErrorKind::Other.into())),
            None
        );
    }
}
