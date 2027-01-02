//! The error numbers that programs see.

use fsmnt_vfs::{FsError, FsErrorKind};
use fuser::Errno;

/// The number for content without a key.
///
/// This is the number of fscrypt, so programs print "required key not available".
#[cfg(any(target_os = "linux", target_os = "android"))]
const KEY_REQUIRED: i32 = libc::ENOKEY;
/// The number for content without a key.
///
/// Only Linux has `ENOKEY`. This is what macOS returns for a file that its data
/// protection has locked.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const KEY_REQUIRED: i32 = libc::EPERM;

/// Returns the error number that fits an error best.
///
/// An I/O error without a more precise meaning becomes `EIO`. Its own number
/// can belong to the image file, so it would mislead a program.
pub(super) fn errno(error: &FsError) -> Errno {
    match error.kind() {
        FsErrorKind::Cancelled => Errno::ECANCELED,
        FsErrorKind::NotFound => Errno::ENOENT,
        FsErrorKind::NotADirectory => Errno::ENOTDIR,
        FsErrorKind::NotAFile => Errno::EISDIR,
        FsErrorKind::PermissionDenied => Errno::EACCES,
        FsErrorKind::InvalidPath | FsErrorKind::InvalidArgument => Errno::EINVAL,
        FsErrorKind::AlreadyExists => Errno::EEXIST,
        FsErrorKind::DirectoryNotEmpty => Errno::ENOTEMPTY,
        FsErrorKind::ReadOnly => Errno::EROFS,
        FsErrorKind::Unsupported => Errno::EOPNOTSUPP,
        FsErrorKind::CrossesDevices => Errno::EXDEV,
        FsErrorKind::NoSpace => Errno::ENOSPC,
        FsErrorKind::FileTooLarge => Errno::EFBIG,
        FsErrorKind::Busy => Errno::EBUSY,
        FsErrorKind::OutOfMemory => Errno::ENOMEM,
        FsErrorKind::KeyRequired => Errno::from_i32(KEY_REQUIRED),
        FsErrorKind::Device | FsErrorKind::Corrupt => Errno::EIO,
    }
}

#[cfg(test)]
mod tests;
