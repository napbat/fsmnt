//! The error numbers that programs see.

use std::io::ErrorKind;

use fsmnt_core::FsError;
use fuser::Errno;

/// Map a filesystem error to the error number that fits best.
///
/// An I/O error without a more precise meaning becomes `EIO`. Its own number
/// can belong to the image file, so it would mislead a program.
pub(super) fn errno(error: &FsError) -> Errno {
    match error {
        FsError::NotFound(_) => Errno::ENOENT,
        FsError::NotADirectory(_) => Errno::ENOTDIR,
        FsError::NotAFile(_) => Errno::EISDIR,
        FsError::PermissionDenied(_) => Errno::EACCES,
        FsError::InvalidPath(_) => Errno::EINVAL,
        FsError::AlreadyExists(_) => Errno::EEXIST,
        FsError::DirectoryNotEmpty(_) => Errno::ENOTEMPTY,
        FsError::ReadOnly(_) => Errno::EROFS,
        FsError::Unsupported(_) => Errno::EOPNOTSUPP,
        FsError::Io(error) => io_errno(error.kind()),
        FsError::Cancelled => Errno::ECANCELED,
        FsError::Filesystem(_) => Errno::EIO,
    }
}

fn io_errno(kind: ErrorKind) -> Errno {
    match kind {
        ErrorKind::CrossesDevices => Errno::EXDEV,
        ErrorKind::StorageFull => Errno::ENOSPC,
        ErrorKind::ResourceBusy => Errno::EBUSY,
        ErrorKind::FileTooLarge => Errno::EFBIG,
        ErrorKind::InvalidFilename => Errno::ENAMETOOLONG,
        ErrorKind::InvalidInput => Errno::EINVAL,
        ErrorKind::IsADirectory => Errno::EISDIR,
        ErrorKind::NotADirectory => Errno::ENOTDIR,
        ErrorKind::PermissionDenied => Errno::EACCES,
        ErrorKind::ReadOnlyFilesystem => Errno::EROFS,
        ErrorKind::OutOfMemory => Errno::ENOMEM,
        ErrorKind::Unsupported => Errno::EOPNOTSUPP,
        _ => Errno::EIO,
    }
}

#[cfg(test)]
mod tests;
