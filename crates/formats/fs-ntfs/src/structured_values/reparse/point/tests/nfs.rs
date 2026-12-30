//! NFS reparse points.

use super::*;

/// Helper: build NFS reparse data with type and payload.
fn make_nfs_data(nfs_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&nfs_type.to_le_bytes());
    data.extend_from_slice(payload);
    data
}

#[test]
fn test_nfs_symbolic_link() {
    // Target = "/mnt/share" in UTF-16LE
    let target_utf16: Vec<u8> = "/mnt/share"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &target_utf16);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::SymbolicLink { .. }));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_LNK);
    assert_eq!(nfs.target_path().unwrap().unwrap(), "/mnt/share");
    assert_eq!(nfs.target_path_bytes().unwrap(), target_utf16.as_slice());
    assert!(nfs.major().is_none());
    assert!(nfs.minor().is_none());
}

#[test]
fn test_nfs_symbolic_link_empty_target() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::SymbolicLink { .. }));
    assert_eq!(nfs.target_path().unwrap().unwrap(), "");
    assert_eq!(nfs.target_path_bytes().unwrap(), []);
}

#[test]
fn test_nfs_symbolic_link_unicode_target() {
    // Target = "/home/用户" in UTF-16LE
    let target_utf16: Vec<u8> = "/home/用户"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &target_utf16);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert_eq!(nfs.target_path().unwrap().unwrap(), "/home/用户");
}

#[test]
fn test_nfs_character_device() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&5u32.to_le_bytes()); // major
    payload.extend_from_slice(&1u32.to_le_bytes()); // minor
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(
        nfs,
        NtfsNfsReparsePoint::CharacterDevice { major: 5, minor: 1 }
    ));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_CHR);
    assert_eq!(nfs.major(), Some(5));
    assert_eq!(nfs.minor(), Some(1));
    assert!(nfs.target_path().is_none());
    assert!(nfs.target_path_bytes().is_none());
}

#[test]
fn test_nfs_block_device() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&8u32.to_le_bytes()); // major
    payload.extend_from_slice(&0u32.to_le_bytes()); // minor
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_BLK, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(
        nfs,
        NtfsNfsReparsePoint::BlockDevice { major: 8, minor: 0 }
    ));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_BLK);
    assert_eq!(nfs.major(), Some(8));
    assert_eq!(nfs.minor(), Some(0));
}

#[test]
fn test_nfs_fifo() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_FIFO, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::Fifo));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_FIFO);
    assert!(nfs.target_path().is_none());
    assert!(nfs.major().is_none());
}

#[test]
fn test_nfs_socket() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_SOCK, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::Socket));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_SOCK);
}

#[test]
fn test_nfs_wrong_tag() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_FIFO, &[]);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::NFS && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_nfs_truncated_header() {
    // Only 7 bytes — not enough for the 8-byte type field
    let rp = make_reparse_point(reparse_tags::NFS, &[0x00; 7]);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_unknown_type() {
    let data = make_nfs_data(0xDEAD_BEEF_CAFE_BABE, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("unknown NFS")
    ));
}

#[test]
fn test_nfs_chr_truncated_device_data() {
    // Type field says CHR but only 4 bytes of device data (need 8)
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &[0x01, 0x00, 0x00, 0x00]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_blk_truncated_device_data() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_BLK, &[0x01, 0x00, 0x00, 0x00]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_device_max_values() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert_eq!(nfs.major(), Some(u32::MAX));
    assert_eq!(nfs.minor(), Some(u32::MAX));
}

#[test]
fn test_nfs_symbolic_link_odd_byte_target() {
    // 3 bytes is not valid UTF-16LE — raw bytes are stored, decode fails
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &[0x41, 0x00, 0x42]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();
    assert_eq!(nfs.target_path_bytes().unwrap(), &[0x41, 0x00, 0x42]);
    let err = nfs.target_path().unwrap().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("odd number of bytes")
    ));
}

#[test]
fn test_nfs_chr_extra_trailing_data() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&5u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&[0xFF; 16]); // extra trailing data
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();
    assert_eq!(nfs.major(), Some(5));
    assert_eq!(nfs.minor(), Some(1));
}

#[test]
fn test_nfs_type_constants() {
    assert_eq!(nfs_types::NFS_SPECFILE_LNK, 0x0000_0000_014B_4E4C);
    assert_eq!(nfs_types::NFS_SPECFILE_CHR, 0x0000_0000_0052_4843);
    assert_eq!(nfs_types::NFS_SPECFILE_BLK, 0x0000_0000_004B_4C42);
    assert_eq!(nfs_types::NFS_SPECFILE_FIFO, 0x0000_0000_4F46_4946);
    assert_eq!(nfs_types::NFS_SPECFILE_SOCK, 0x0000_0000_4B43_4F53);
}
