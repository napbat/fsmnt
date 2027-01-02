//! Unit tests for the mountpoint rules.

use super::drive_letter_root;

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
