//! Unit tests for the error numbers.

use std::io::ErrorKind;

use fsmnt_vfs::FsError;

use super::errno;

#[test]
fn each_error_has_a_precise_number() {
    let path = String::new;
    for (error, expected) in [
        (FsError::NotFound(path()), libc::ENOENT),
        (FsError::NotADirectory(path()), libc::ENOTDIR),
        (FsError::NotAFile(path()), libc::EISDIR),
        (FsError::PermissionDenied(path()), libc::EACCES),
        (FsError::InvalidPath(path()), libc::EINVAL),
        (FsError::AlreadyExists(path()), libc::EEXIST),
        (FsError::DirectoryNotEmpty(path()), libc::ENOTEMPTY),
        (FsError::ReadOnly(path()), libc::EROFS),
        (FsError::Unsupported("test"), libc::EOPNOTSUPP),
        (FsError::CrossesDevices, libc::EXDEV),
        (FsError::NoSpace, libc::ENOSPC),
        (FsError::Busy, libc::EBUSY),
        (FsError::KeyRequired("no key".into()), super::KEY_REQUIRED),
        (FsError::damaged("damaged"), libc::EIO),
        (FsError::Io(ErrorKind::CrossesDevices.into()), libc::EXDEV),
        (FsError::Io(ErrorKind::StorageFull.into()), libc::ENOSPC),
        (FsError::Io(ErrorKind::ResourceBusy.into()), libc::EBUSY),
        (FsError::Io(ErrorKind::UnexpectedEof.into()), libc::EIO),
    ] {
        assert_eq!(errno(&error).code(), expected, "{error:?}");
    }
}
