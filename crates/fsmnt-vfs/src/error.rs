//! Why an operation on a filesystem failed.

use std::io;

/// Errors returned by [`TargetFilesystem`](crate::TargetFilesystem) operations.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// The caller cancelled the operation through its progress function.
    #[error("the operation was cancelled")]
    Cancelled,
    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// The path does not exist.
    #[error("Path not found: {0}")]
    NotFound(String),

    /// The path exists but is not a directory.
    #[error("Not a directory: {0}")]
    NotADirectory(String),

    /// The path exists but is not a file.
    #[error("Not a file: {0}")]
    NotAFile(String),

    /// Access to the path was denied.
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    /// The path is malformed or escapes the filesystem root.
    #[error("Invalid path: {0}")]
    InvalidPath(String),

    /// The path to create exists already.
    #[error("Already exists: {0}")]
    AlreadyExists(String),

    /// The directory to remove has entries.
    #[error("Directory not empty: {0}")]
    DirectoryNotEmpty(String),

    /// The source of the path cannot change.
    #[error("Read-only: {0}")]
    ReadOnly(String),

    /// The filesystem does not implement an operation.
    #[error("Not supported: {0}")]
    Unsupported(&'static str),

    /// Backend-specific filesystem failure.
    #[error("Filesystem error: {0}")]
    Filesystem(String),
}

/// Result alias for [`TargetFilesystem`](crate::TargetFilesystem) operations.
pub type FsResult<T> = Result<T, FsError>;
