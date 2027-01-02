//! The NTSTATUS values that programs see.

use dokan::NtStatus;
use fsmnt_vfs::{FsError, FsErrorKind};

use crate::volume::log_failure;

const STATUS_CANCELLED: NtStatus = ntstatus(0xC000_0120);
const STATUS_IO_DEVICE_ERROR: NtStatus = ntstatus(0xC000_0185);
const STATUS_FILE_ENCRYPTED: NtStatus = ntstatus(0xC000_0293);
const STATUS_FILE_TOO_LARGE: NtStatus = ntstatus(0xC000_0904);

/// The status for a time that the filesystem interface cannot hold.
pub(super) const INVALID_TIME: NtStatus = NtStatus::INVALID_PARAMETER;

const fn ntstatus(value: u32) -> NtStatus {
    NtStatus::from_raw(value.cast_signed())
}

/// Returns the status that fits an error best.
pub(super) fn status(error: &FsError) -> NtStatus {
    match error.kind() {
        FsErrorKind::Cancelled => STATUS_CANCELLED,
        FsErrorKind::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        FsErrorKind::NotADirectory => NtStatus::NOT_A_DIRECTORY,
        FsErrorKind::NotAFile => NtStatus::FILE_IS_A_DIRECTORY,
        FsErrorKind::PermissionDenied => NtStatus::ACCESS_DENIED,
        FsErrorKind::InvalidPath => NtStatus::OBJECT_NAME_INVALID,
        FsErrorKind::AlreadyExists => NtStatus::OBJECT_NAME_COLLISION,
        FsErrorKind::DirectoryNotEmpty => NtStatus::DIRECTORY_NOT_EMPTY,
        FsErrorKind::ReadOnly => NtStatus::MEDIA_WRITE_PROTECTED,
        FsErrorKind::Unsupported => NtStatus::NOT_SUPPORTED,
        FsErrorKind::CrossesDevices => NtStatus::NOT_SAME_DEVICE,
        FsErrorKind::NoSpace => NtStatus::DISK_FULL,
        FsErrorKind::FileTooLarge => STATUS_FILE_TOO_LARGE,
        FsErrorKind::Busy => NtStatus::SHARING_VIOLATION,
        FsErrorKind::InvalidArgument => NtStatus::INVALID_PARAMETER,
        FsErrorKind::OutOfMemory => NtStatus::INSUFFICIENT_RESOURCES,
        // Windows says "the specified file is encrypted". The usual answer of
        // EFS, `STATUS_ACCESS_DENIED`, sends the user to the permissions.
        FsErrorKind::KeyRequired => STATUS_FILE_ENCRYPTED,
        FsErrorKind::Device => STATUS_IO_DEVICE_ERROR,
        FsErrorKind::Corrupt => NtStatus::FILE_CORRUPT_ERROR,
    }
}

/// Makes a function for `map_err` that returns the status of an error, and logs
/// the error if it tells about the source.
pub(super) fn failed<'a>(operation: &'a str, path: &'a str) -> impl Fn(FsError) -> NtStatus + 'a {
    move |error| {
        log_failure(operation, path, &error);
        status(&error)
    }
}

/// The same as [`failed`] for an operation that makes `path`. Without the parent
/// directory, Windows expects another status than without the object.
pub(super) fn failed_to_make<'a>(
    operation: &'a str,
    path: &'a str,
) -> impl Fn(FsError) -> NtStatus + 'a {
    let failed = failed(operation, path);
    move |error| match error.kind() {
        FsErrorKind::NotFound => NtStatus::OBJECT_PATH_NOT_FOUND,
        _ => failed(error),
    }
}

#[cfg(test)]
mod tests;
