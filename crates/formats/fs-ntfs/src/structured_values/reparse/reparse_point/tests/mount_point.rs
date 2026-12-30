//! Mount points.

use super::*;

/// Builds mount point reparse data: 8-byte header + path buffer.
fn mount_point_data(substitute: &[u8], print: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_offset
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_length
    data.extend_from_slice(substitute);
    data.extend_from_slice(print);
    data
}

#[test]
fn test_mount_point_basic() {
    let substitute: Vec<u8> = r"\??\Volume{1}"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = r"D:\mount"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = mount_point_data(&substitute, &print);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();

    assert_eq!(mp.substitute_name_bytes(), &substitute[..]);
    assert_eq!(mp.print_name_bytes(), &print[..]);
    assert_eq!(mp.substitute_name().unwrap(), r"\??\Volume{1}");
    assert_eq!(mp.print_name().unwrap(), r"D:\mount");
}

#[test]
fn test_mount_point_nonzero_print_offset() {
    // print name placed after substitute; pins print_name_offset +
    // print_name_length arithmetic and substitute_name_end arithmetic.
    let substitute: Vec<u8> = "AB".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let print: Vec<u8> = "CDE".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let data = mount_point_data(&substitute, &print);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "AB");
    assert_eq!(mp.print_name().unwrap(), "CDE");
}

#[test]
fn test_mount_point_header_only_accepted() {
    // data.len() == MOUNT_POINT_REPARSE_DATA_HEADER_SIZE (8): the `<` check
    // is false, so an empty-path mount point is accepted. A `< -> <=`
    // mutant would reject len == 8.
    let data = mount_point_data(&[], &[]);
    assert_eq!(data.len(), MOUNT_POINT_REPARSE_DATA_HEADER_SIZE);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "");
    assert_eq!(mp.print_name().unwrap(), "");
    assert_eq!(mp.substitute_name_bytes(), []);
}

#[test]
fn test_mount_point_substitute_exact_fit() {
    // substitute_name_end == path_buffer.len() exactly (substitute fills
    // the whole buffer, print is empty at offset 0). The original `>` is
    // false (accept); a `> -> >=` mutant would reject the
    // exact-fit case. The successful parse kills `> -> >=`.
    let substitute: Vec<u8> = "FULL".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length (empty)
    data.extend_from_slice(&substitute); // path buffer == substitute exactly
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "FULL");
    assert_eq!(mp.print_name().unwrap(), "");
}

#[test]
fn test_mount_point_wrong_tag() {
    let data = mount_point_data(&[0, 0], &[0, 0]);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::MOUNT_POINT && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_mount_point_truncated_header() {
    // 7 bytes < 8-byte mount point header.
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &[0u8; 7]);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_mount_point_substitute_beyond_buffer() {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // substitute_name_length (too big)
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length
    data.extend_from_slice(&[0u8; 4]); // only 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("substitute name extends")
    ));
}

#[test]
fn test_mount_point_print_beyond_buffer() {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&2u16.to_le_bytes()); // substitute_name_length (fits)
    data.extend_from_slice(&2u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // print_name_length (too big)
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("print name extends")
    ));
}
