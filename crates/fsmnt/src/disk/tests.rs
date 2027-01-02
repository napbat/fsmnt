use std::io;
use std::path::{Path, PathBuf};

use fsmnt_device::HostDriveError;
use fsmnt_vfs::FsError;

use super::DiskError;
use super::system::plain_path;
use crate::{DriveLayoutError, OpenDeviceError};

#[test]
fn a_missing_right_is_found_in_each_error() {
    let denied = || HostDriveError::AccessDenied;
    let io = || io::Error::from(io::ErrorKind::PermissionDenied);
    for error in [
        DiskError::Drive(denied()),
        DiskError::Drive(HostDriveError::Io(io())),
        DiskError::Layout(DriveLayoutError::Drive(denied())),
        DiskError::Io(io()),
        DiskError::Filesystem(FsError::PermissionDenied("a".to_string())),
        DiskError::Device(OpenDeviceError::Drive(denied())),
        DiskError::Device(OpenDeviceError::Layout(DriveLayoutError::Drive(denied()))),
    ] {
        assert!(error.is_access_denied(), "{error:?}");
    }
    for error in [
        DiskError::Drive(HostDriveError::NotFound("7".to_string())),
        DiskError::Io(io::ErrorKind::NotFound.into()),
        DiskError::NoVolume {
            path: "x".into(),
            unread: Vec::new(),
        },
    ] {
        assert!(!error.is_access_denied(), "{error:?}");
    }
}

#[test]
#[cfg(windows)]
fn a_verbatim_path_becomes_a_path_below_a_mount_point() {
    for (path, expected) in [
        (r"\\?\C:\Users\x", r"C:\Users\x"),
        (r"\\?\C:\", r"C:\"),
        (r"D:\a", r"D:\a"),
        (r"\\?\UNC\host\share\a", r"\\host\share\a"),
    ] {
        assert_eq!(
            plain_path(Path::new(path)).ok(),
            Some(PathBuf::from(expected))
        );
    }
}

#[test]
#[cfg(unix)]
fn a_path_stays_as_it_is() {
    assert_eq!(
        plain_path(Path::new("/a/b")).ok(),
        Some(PathBuf::from("/a/b"))
    );
}
