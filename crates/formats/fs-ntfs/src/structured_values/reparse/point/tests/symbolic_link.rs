//! Symbolic links.

use super::*;

#[test]
fn test_symlink_flags_constants() {
    assert_eq!(symlink_flags::ABSOLUTE, 0x0000_0000);
    assert_eq!(symlink_flags::SYMLINK_FLAG_RELATIVE, 0x0000_0001);
}

/// Builds symbolic link reparse data: 12-byte header + path buffer.
/// Substitute name is placed at offset 0, print name after it.
fn symlink_data(substitute: &[u8], print: &[u8], relative: bool) -> Vec<u8> {
    let sub_off = 0u16;
    let sub_len = u16::try_from(substitute.len()).expect("test value fits u16");
    let print_off = u16::try_from(substitute.len()).expect("test value fits u16");
    let print_len = u16::try_from(print.len()).expect("test value fits u16");
    let flags: u32 = if relative {
        symlink_flags::SYMLINK_FLAG_RELATIVE
    } else {
        0
    };

    let mut data = Vec::new();
    data.extend_from_slice(&sub_off.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&sub_len.to_le_bytes()); // substitute_name_length
    data.extend_from_slice(&print_off.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&print_len.to_le_bytes()); // print_name_length
    data.extend_from_slice(&flags.to_le_bytes()); // flags
    data.extend_from_slice(substitute);
    data.extend_from_slice(print);
    data
}

#[test]
fn test_symbolic_link_absolute() {
    let substitute: Vec<u8> = r"\??\C:\target"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = r"C:\target"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = symlink_data(&substitute, &print, false);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();

    assert_eq!(sym.substitute_name_bytes(), &substitute[..]);
    assert_eq!(sym.print_name_bytes(), &print[..]);
    assert_eq!(sym.substitute_name().unwrap(), r"\??\C:\target");
    assert_eq!(sym.print_name().unwrap(), r"C:\target");
    assert!(!sym.is_relative());
}

#[test]
fn test_symbolic_link_relative() {
    let substitute: Vec<u8> = "..\\sibling"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = "sibling"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = symlink_data(&substitute, &print, true);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();

    assert!(sym.is_relative());
    assert_eq!(sym.substitute_name().unwrap(), "..\\sibling");
    assert_eq!(sym.print_name().unwrap(), "sibling");
}

#[test]
fn test_symbolic_link_nonzero_offsets() {
    // Place the substitute name after the print name in the buffer so
    // a nonzero substitute_name_offset is exercised. This pins the
    // `substitute_name_offset + substitute_name_length` arithmetic.
    let print: Vec<u8> = "P".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let substitute: Vec<u8> = "TARGET".encode_utf16().flat_map(u16::to_le_bytes).collect();

    let mut data = Vec::new();
    // substitute placed after print: offset = print.len()
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_length
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&print);
    data.extend_from_slice(&substitute);

    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "TARGET");
    assert_eq!(sym.print_name().unwrap(), "P");
}

#[test]
fn test_symbolic_link_wrong_tag() {
    let data = symlink_data(&[0, 0], &[0, 0], false);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::SYMLINK && actual == reparse_tags::MOUNT_POINT)
    );
}

#[test]
fn test_symbolic_link_truncated_header() {
    // 11 bytes < 12-byte symlink header.
    let rp = make_reparse_point(reparse_tags::SYMLINK, &[0u8; 11]);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_symbolic_link_substitute_beyond_buffer() {
    // substitute_name_length claims more bytes than the path buffer has.
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // substitute_name_length (too big)
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&[0u8; 4]); // only 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("substitute name extends")
    ));
}

#[test]
fn test_symbolic_link_print_beyond_buffer() {
    // print_name_offset + length exceeds the path buffer, but substitute
    // fits. This isolates the print-name bounds check from the substitute
    // check (distinguishing `print_name_end > path_buffer.len()`).
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&2u16.to_le_bytes()); // substitute_name_length (fits)
    data.extend_from_slice(&2u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // print_name_length (too big)
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("print name extends")
    ));
}

#[test]
fn test_symbolic_link_header_only_accepted() {
    // data.len() == SYMLINK_REPARSE_DATA_HEADER_SIZE (12): the `<` check is
    // false, so an empty-path symlink (both names zero-length at offset 0)
    // is accepted. A `< -> <=` mutant would reject len == 12.
    let data = symlink_data(&[], &[], false);
    assert_eq!(data.len(), SYMLINK_REPARSE_DATA_HEADER_SIZE);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "");
    assert_eq!(sym.print_name().unwrap(), "");
    assert_eq!(sym.substitute_name_bytes(), []);
}

#[test]
fn test_symbolic_link_exact_fit_boundary() {
    // print name occupies exactly the rest of the buffer: print_name_end
    // == path_buffer.len() must be accepted (boundary for `>` vs `>=`).
    let sub: Vec<u8> = "A".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let print: Vec<u8> = "BB".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let data = symlink_data(&sub, &print, false);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "A");
    assert_eq!(sym.print_name().unwrap(), "BB");
}
