//! Unit tests for the mountpoint rules.

use super::{drive_letter_root, mount_error, unmount};
use crate::MountError;

#[test]
fn drive_letter_mountpoints_resolve_to_their_volume_root() {
    assert_eq!(drive_letter_root("Z:").as_deref(), Some("Z:\\"));
    assert_eq!(drive_letter_root("z:\\").as_deref(), Some("z:\\"));
    assert_eq!(drive_letter_root("Z:/").as_deref(), Some("Z:\\"));
}

#[test]
fn directory_mountpoints_have_no_volume_root() {
    assert_eq!(drive_letter_root(r"C:\mnt\evidence"), None);
    assert_eq!(drive_letter_root("mnt"), None);
    assert_eq!(drive_letter_root(""), None);
}

#[test]
fn a_mount_point_in_use_differs_from_a_missing_one() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let used = directory.path().to_str().expect("a UTF-8 path");
    let error = mount_error(used, dokan::MountError::Mount);
    assert!(
        matches!(error, MountError::MountPointInUse { .. }),
        "{error:?}"
    );
    let missing = format!(r"{used}\missing");
    let error = mount_error(&missing, dokan::MountError::Mount);
    assert!(
        matches!(error, MountError::InvalidMountPoint { .. }),
        "{error:?}"
    );
}

#[test]
fn an_ordinary_directory_is_not_mounted() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let error = unmount(directory.path().to_str().expect("a UTF-8 path"));
    assert!(
        matches!(error, Err(MountError::NotMounted { .. })),
        "{error:?}"
    );
}
