//! The NTSTATUS values that programs see.

use std::io::ErrorKind;

use dokan::NtStatus;
use dokan::status::{
    STATUS_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
    STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SHARING_VIOLATION,
    STATUS_UNSUCCESSFUL,
};
use fsmnt_core::FsError;

pub(super) const STATUS_NOT_SUPPORTED: NtStatus = ntstatus(0xC000_00BB);
const STATUS_DISK_FULL: NtStatus = ntstatus(0xC000_007F);
const STATUS_INSUFFICIENT_RESOURCES: NtStatus = ntstatus(0xC000_009A);
const STATUS_MEDIA_WRITE_PROTECTED: NtStatus = ntstatus(0xC000_00A2);
const STATUS_NOT_SAME_DEVICE: NtStatus = ntstatus(0xC000_00D4);
const STATUS_IO_DEVICE_ERROR: NtStatus = ntstatus(0xC000_0185);
const STATUS_FILE_TOO_LARGE: NtStatus = ntstatus(0xC000_0904);

/// The status for a time that the filesystem interface cannot hold.
pub(super) const INVALID_TIME: NtStatus = STATUS_INVALID_PARAMETER;

const fn ntstatus(value: u32) -> NtStatus {
    NtStatus::from_raw(value.cast_signed())
}

/// Maps a filesystem error to the status that fits best.
pub(super) fn status(error: &FsError) -> NtStatus {
    match error {
        FsError::NotFound(_) => STATUS_OBJECT_NAME_NOT_FOUND,
        FsError::NotADirectory(_) => STATUS_NOT_A_DIRECTORY,
        FsError::NotAFile(_) => STATUS_FILE_IS_A_DIRECTORY,
        FsError::PermissionDenied(_) => STATUS_ACCESS_DENIED,
        FsError::InvalidPath(_) => STATUS_OBJECT_NAME_INVALID,
        FsError::AlreadyExists(_) => STATUS_OBJECT_NAME_COLLISION,
        FsError::DirectoryNotEmpty(_) => STATUS_DIRECTORY_NOT_EMPTY,
        FsError::ReadOnly(_) => STATUS_MEDIA_WRITE_PROTECTED,
        FsError::Unsupported(_) => STATUS_NOT_SUPPORTED,
        FsError::Io(error) => io_status(error.kind()),
        FsError::Filesystem(_) => STATUS_UNSUCCESSFUL,
    }
}

fn io_status(kind: ErrorKind) -> NtStatus {
    match kind {
        ErrorKind::CrossesDevices => STATUS_NOT_SAME_DEVICE,
        ErrorKind::StorageFull => STATUS_DISK_FULL,
        ErrorKind::ResourceBusy => STATUS_SHARING_VIOLATION,
        ErrorKind::FileTooLarge => STATUS_FILE_TOO_LARGE,
        ErrorKind::InvalidFilename => STATUS_OBJECT_NAME_INVALID,
        ErrorKind::InvalidInput => STATUS_INVALID_PARAMETER,
        ErrorKind::IsADirectory => STATUS_FILE_IS_A_DIRECTORY,
        ErrorKind::NotADirectory => STATUS_NOT_A_DIRECTORY,
        ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
        ErrorKind::ReadOnlyFilesystem => STATUS_MEDIA_WRITE_PROTECTED,
        ErrorKind::OutOfMemory => STATUS_INSUFFICIENT_RESOURCES,
        ErrorKind::Unsupported => STATUS_NOT_SUPPORTED,
        _ => STATUS_IO_DEVICE_ERROR,
    }
}

#[cfg(test)]
mod tests;
