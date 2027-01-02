//! Why an operation on a filesystem failed.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use core::error::Error;

use fsmnt_parser_core::memory::{OutOfMemory, try_box, try_to_string};
#[cfg(not(feature = "std"))]
use fsmnt_parser_core::{ErrorKind, io_error_kind};
use nostdio::IoError;

/// Errors returned by [`TargetFilesystem`](crate::TargetFilesystem) operations.
///
/// A caller that must give a status to an operating system matches on
/// [`kind`](Self::kind), which also sorts the I/O errors of the host.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FsError {
    /// The caller cancelled the operation through its progress function.
    #[error("the operation was cancelled")]
    Cancelled,
    /// The source could not be read or written.
    #[error("I/O error: {0}")]
    Io(#[from] IoError),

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

    /// A move from one filesystem to another one.
    #[error("the two paths are on different filesystems")]
    CrossesDevices,

    /// The source of the operation is in use, such as a mount point.
    #[error("the file is in use")]
    Busy,

    /// The volume, or a directory with a fixed size, is full.
    #[error("no space is left on the volume")]
    NoSpace,

    /// The filesystem cannot hold a file of this size.
    #[error("the file is too large for the filesystem")]
    FileTooLarge,

    /// An argument that no file can have, such as an offset past the largest one.
    #[error("invalid argument")]
    InvalidArgument,

    /// The memory for the operation could not be allocated.
    #[error("out of memory")]
    OutOfMemory,

    /// An open handle went to a filesystem that did not make it. This is a
    /// mistake of the program.
    #[error("the handle belongs to another filesystem")]
    ForeignHandle,

    /// The content is encrypted, and the filesystem does not have its key.
    #[error(transparent)]
    KeyRequired(Box<dyn Error + Send + Sync>),

    /// The structures of the filesystem are damaged, or this crate does not know
    /// them. The value is the error of the parser, for a downcast.
    #[error(transparent)]
    Format(Box<dyn Error + Send + Sync>),
}

impl From<OutOfMemory> for FsError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl FsError {
    /// Makes an [`FsError::Format`] from the error of a parser, or
    /// [`FsError::OutOfMemory`] if there is no memory for it.
    pub fn format(error: impl Error + Send + Sync + 'static) -> Self {
        match try_box(error) {
            Ok(error) => Self::Format(error),
            Err(error) => error.into(),
        }
    }

    /// Makes an [`FsError::KeyRequired`] from the error that names the key, or
    /// [`FsError::OutOfMemory`] if there is no memory for it.
    pub fn key_required(error: impl Error + Send + Sync + 'static) -> Self {
        match try_box(error) {
            Ok(error) => Self::KeyRequired(error),
            Err(error) => error.into(),
        }
    }

    /// Makes an [`FsError::Format`] from a text that tells what is damaged.
    pub fn damaged(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::format(Damaged(reason.into()))
    }

    /// Makes an error about `path`, or [`FsError::OutOfMemory`] if there is no
    /// memory for the path.
    ///
    /// ```
    /// use fsmnt_vfs::FsError;
    ///
    /// let error = FsError::with_path(FsError::NotFound, "etc/fstab");
    /// assert!(matches!(error, FsError::NotFound(path) if path == "etc/fstab"));
    /// ```
    pub fn with_path(kind: fn(String) -> Self, path: &str) -> Self {
        match try_to_string(path) {
            Ok(path) => kind(path),
            Err(error) => error.into(),
        }
    }

    /// Returns the kind of the failure.
    #[must_use]
    pub fn kind(&self) -> FsErrorKind {
        match self {
            Self::Cancelled => FsErrorKind::Cancelled,
            #[cfg(feature = "std")]
            Self::Io(error) => io_kind(error),
            #[cfg(not(feature = "std"))]
            Self::Io(error) => io_kind(io_error_kind(error)),
            Self::NotFound(_) => FsErrorKind::NotFound,
            Self::NotADirectory(_) => FsErrorKind::NotADirectory,
            Self::NotAFile(_) => FsErrorKind::NotAFile,
            Self::PermissionDenied(_) => FsErrorKind::PermissionDenied,
            Self::InvalidPath(_) => FsErrorKind::InvalidPath,
            Self::AlreadyExists(_) => FsErrorKind::AlreadyExists,
            Self::DirectoryNotEmpty(_) => FsErrorKind::DirectoryNotEmpty,
            Self::ReadOnly(_) => FsErrorKind::ReadOnly,
            Self::Unsupported(_) => FsErrorKind::Unsupported,
            Self::CrossesDevices => FsErrorKind::CrossesDevices,
            Self::Busy => FsErrorKind::Busy,
            Self::NoSpace => FsErrorKind::NoSpace,
            Self::FileTooLarge => FsErrorKind::FileTooLarge,
            Self::InvalidArgument | Self::ForeignHandle => FsErrorKind::InvalidArgument,
            Self::OutOfMemory => FsErrorKind::OutOfMemory,
            Self::KeyRequired(_) => FsErrorKind::KeyRequired,
            Self::Format(_) => FsErrorKind::Corrupt,
        }
    }
}

/// Damage without an error type of its own.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Damaged(Cow<'static, str>);

/// The kind of an [`FsError`], to choose a status code.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FsErrorKind {
    /// The caller cancelled the operation.
    Cancelled,
    /// The path does not exist.
    NotFound,
    /// The path is not a directory.
    NotADirectory,
    /// The path is not a file.
    NotAFile,
    /// The system or the filesystem denied the access.
    PermissionDenied,
    /// No file can have this name.
    InvalidPath,
    /// The path exists already.
    AlreadyExists,
    /// The directory has entries.
    DirectoryNotEmpty,
    /// The source cannot change.
    ReadOnly,
    /// The filesystem does not implement the operation.
    Unsupported,
    /// The two paths are on different filesystems.
    CrossesDevices,
    /// The volume is full.
    NoSpace,
    /// The file would be too large.
    FileTooLarge,
    /// Another program uses the file.
    Busy,
    /// An argument has no meaning.
    InvalidArgument,
    /// The memory is not enough.
    OutOfMemory,
    /// The content is encrypted, and there is no key.
    KeyRequired,
    /// The source could not be read or written.
    Device,
    /// The structures of the filesystem are damaged or not known.
    Corrupt,
}

#[cfg(feature = "std")]
fn io_kind(error: &IoError) -> FsErrorKind {
    use std::io::ErrorKind;

    match error.kind() {
        ErrorKind::NotFound => FsErrorKind::NotFound,
        ErrorKind::NotADirectory => FsErrorKind::NotADirectory,
        ErrorKind::IsADirectory => FsErrorKind::NotAFile,
        ErrorKind::PermissionDenied => FsErrorKind::PermissionDenied,
        ErrorKind::InvalidFilename => FsErrorKind::InvalidPath,
        ErrorKind::AlreadyExists => FsErrorKind::AlreadyExists,
        ErrorKind::DirectoryNotEmpty => FsErrorKind::DirectoryNotEmpty,
        ErrorKind::ReadOnlyFilesystem => FsErrorKind::ReadOnly,
        ErrorKind::Unsupported => FsErrorKind::Unsupported,
        ErrorKind::CrossesDevices => FsErrorKind::CrossesDevices,
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => FsErrorKind::NoSpace,
        ErrorKind::FileTooLarge => FsErrorKind::FileTooLarge,
        ErrorKind::ResourceBusy => FsErrorKind::Busy,
        ErrorKind::InvalidInput => FsErrorKind::InvalidArgument,
        ErrorKind::OutOfMemory => FsErrorKind::OutOfMemory,
        _ => FsErrorKind::Device,
    }
}

// Another crate of the build can turn on `std` for `IoError` only, so this does not
// name the variants of the error.
#[cfg(not(feature = "std"))]
const fn io_kind(kind: ErrorKind) -> FsErrorKind {
    match kind {
        ErrorKind::InvalidInput => FsErrorKind::InvalidArgument,
        ErrorKind::OutOfMemory => FsErrorKind::OutOfMemory,
        _ => FsErrorKind::Device,
    }
}

/// Result alias for [`TargetFilesystem`](crate::TargetFilesystem) operations.
pub type FsResult<T> = Result<T, FsError>;
