//! WSL symbolic links.

use super::*;

#[test]
fn test_lx_symlink_simple_path() {
    // Version 2, target = "/usr/bin/test"
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes()); // version
    data.extend_from_slice(b"/usr/bin/test");
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "/usr/bin/test");
    assert_eq!(lx.target_path_bytes(), b"/usr/bin/test");
}

#[test]
fn test_lx_symlink_relative_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(b"../lib/libfoo.so");
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "../lib/libfoo.so");
}

#[test]
fn test_lx_symlink_empty_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    // No path bytes after header
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "");
    assert_eq!(lx.target_path_bytes(), []);
}

#[test]
fn test_lx_symlink_wrong_tag() {
    let data = 2u32.to_le_bytes();
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::LX_SYMLINK && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_lx_symlink_truncated_header() {
    // Only 3 bytes — not enough for a 4-byte version field
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &[0x02, 0x00, 0x00]);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_lx_symlink_wrong_version() {
    let data = 1u32.to_le_bytes(); // version 1, not 2
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("version")
    ));
}

#[test]
fn test_lx_symlink_invalid_utf8() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&[0xFF, 0xFE, 0x80]); // invalid UTF-8
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    // Raw bytes are accessible
    assert_eq!(lx.target_path_bytes(), &[0xFF, 0xFE, 0x80]);
    // But decoding to str fails
    assert!(lx.target_path().is_err());
}

#[test]
fn test_lx_symlink_unicode_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice("/home/用户/文件".as_bytes());
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "/home/用户/文件");
}
