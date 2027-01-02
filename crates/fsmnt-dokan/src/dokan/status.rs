//! The NTSTATUS values that programs see.

use std::io::ErrorKind;

use dokan::NtStatus;
use fsmnt_core::FsError;

const STATUS_CANCELLED: NtStatus = ntstatus(0xC000_0120);
const STATUS_IO_DEVICE_ERROR: NtStatus = ntstatus(0xC000_0185);
const STATUS_FILE_TOO_LARGE: NtStatus = ntstatus(0xC000_0904);

/// The status for a time that the filesystem interface cannot hold.
pub(super) const INVALID_TIME: NtStatus = NtStatus::INVALID_PARAMETER;

const fn ntstatus(value: u32) -> NtStatus {
    NtStatus::from_raw(value.cast_signed())
}

/// Maps a filesystem error to the status that fits best.
pub(super) fn status(error: &FsError) -> NtStatus {
    match error {
        FsError::NotFound(_) => NtStatus::OBJECT_NAME_NOT_FOUND,
        FsError::NotADirectory(_) => NtStatus::NOT_A_DIRECTORY,
        FsError::NotAFile(_) => NtStatus::FILE_IS_A_DIRECTORY,
        FsError::PermissionDenied(_) => NtStatus::ACCESS_DENIED,
        FsError::InvalidPath(_) => NtStatus::OBJECT_NAME_INVALID,
        FsError::AlreadyExists(_) => NtStatus::OBJECT_NAME_COLLISION,
        FsError::DirectoryNotEmpty(_) => NtStatus::DIRECTORY_NOT_EMPTY,
        FsError::ReadOnly(_) => NtStatus::MEDIA_WRITE_PROTECTED,
        FsError::Unsupported(_) => NtStatus::NOT_SUPPORTED,
        FsError::Io(error) => io_status(error.kind()),
        FsError::Cancelled => STATUS_CANCELLED,
        FsError::Filesystem(_) => NtStatus::UNSUCCESSFUL,
    }
}

fn io_status(kind: ErrorKind) -> NtStatus {
    match kind {
        ErrorKind::CrossesDevices => NtStatus::NOT_SAME_DEVICE,
        ErrorKind::StorageFull => NtStatus::DISK_FULL,
        ErrorKind::ResourceBusy => NtStatus::SHARING_VIOLATION,
        ErrorKind::FileTooLarge => STATUS_FILE_TOO_LARGE,
        ErrorKind::InvalidFilename => NtStatus::OBJECT_NAME_INVALID,
        ErrorKind::InvalidInput => NtStatus::INVALID_PARAMETER,
        ErrorKind::IsADirectory => NtStatus::FILE_IS_A_DIRECTORY,
        ErrorKind::NotADirectory => NtStatus::NOT_A_DIRECTORY,
        ErrorKind::PermissionDenied => NtStatus::ACCESS_DENIED,
        ErrorKind::ReadOnlyFilesystem => NtStatus::MEDIA_WRITE_PROTECTED,
        ErrorKind::OutOfMemory => NtStatus::INSUFFICIENT_RESOURCES,
        ErrorKind::Unsupported => NtStatus::NOT_SUPPORTED,
        _ => STATUS_IO_DEVICE_ERROR,
    }
}

#[cfg(test)]
mod tests;
