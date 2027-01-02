//! Unit tests for the NTSTATUS values.

use std::io::ErrorKind;

use fsmnt_vfs::FsError;

use super::{ntstatus, status};

#[test]
fn each_error_has_a_precise_status() {
    let path = String::new;
    for (error, expected) in [
        (FsError::NotFound(path()), 0xC000_0034),
        (FsError::NotADirectory(path()), 0xC000_0103),
        (FsError::NotAFile(path()), 0xC000_00BA),
        (FsError::PermissionDenied(path()), 0xC000_0022),
        (FsError::InvalidPath(path()), 0xC000_0033),
        (FsError::AlreadyExists(path()), 0xC000_0035),
        (FsError::DirectoryNotEmpty(path()), 0xC000_0101),
        (FsError::ReadOnly(path()), 0xC000_00A2),
        (FsError::Unsupported("test"), 0xC000_00BB),
        (FsError::CrossesDevices, 0xC000_00D4),
        (FsError::NoSpace, 0xC000_007F),
        (FsError::Busy, 0xC000_0043),
        (FsError::KeyRequired("no key".into()), 0xC000_0293),
        (FsError::damaged("damaged"), 0xC000_0102),
        (FsError::Io(ErrorKind::CrossesDevices.into()), 0xC000_00D4),
        (FsError::Io(ErrorKind::StorageFull.into()), 0xC000_007F),
        (FsError::Io(ErrorKind::ResourceBusy.into()), 0xC000_0043),
        (FsError::Io(ErrorKind::UnexpectedEof.into()), 0xC000_0185),
    ] {
        assert_eq!(status(&error), ntstatus(expected), "{error:?}");
    }
}
