//! The generic `NtfsReparsePoint`.

use super::*;

/// Parses a reparse point through its real `from_bytes` constructor.
/// `tag` is the 4-byte tag; `data` is the reparse data after the
/// 8-byte common header. `reparse_data_length` is set to `data.len()`.
fn parse_reparse_point(tag: u32, data: &[u8]) -> NtfsReparsePoint {
    let mut buf = Vec::new();
    buf.extend_from_slice(&tag.to_le_bytes()); // reparse_tag (offset 0)
    buf.extend_from_slice(
        &u16::try_from(data.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // reparse_data_length (offset 4)
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved (offset 6)
    buf.extend_from_slice(data);
    NtfsReparsePoint::from_bytes(&buf, NtfsPosition::none()).expect("valid reparse point")
}

#[test]
fn test_reparse_point_is_microsoft_true() {
    // SYMLINK tag 0xA000_000C has the M bit (0x8000_0000) set.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 12]);
    assert!(rp.is_microsoft());
    assert_eq!(rp.tag(), reparse_tags::SYMLINK);
}

#[test]
fn test_reparse_point_is_microsoft_false() {
    // A third-party tag without the M bit. data_length < GUID_SIZE so
    // no GUID is consumed and parsing succeeds with empty data.
    let rp = parse_reparse_point(0x0000_0042, &[]);
    assert!(!rp.is_microsoft());
}

#[test]
fn test_reparse_point_is_name_surrogate_true() {
    // SYMLINK tag 0xA000_000C has the N bit (0x2000_0000) set.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 12]);
    assert!(rp.is_name_surrogate());
}

#[test]
fn test_reparse_point_is_name_surrogate_false() {
    // WOF tag 0x8000_0017 is Microsoft (M bit) but NOT a name surrogate
    // (N bit 0x2000_0000 clear). This distinguishes is_name_surrogate
    // from is_microsoft and pins the exact bit mask.
    let rp = parse_reparse_point(reparse_tags::WOF, &[]);
    assert!(rp.is_microsoft());
    assert!(!rp.is_name_surrogate());
}

#[test]
fn test_reparse_point_guid_present_for_third_party() {
    // Third-party tag (no M bit) with >= 16 bytes of data: the parser
    // consumes a GUID. Use a recognizable GUID byte pattern.
    let guid_bytes: [u8; GUID_SIZE] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10,
    ];
    let mut data = Vec::new();
    data.extend_from_slice(&guid_bytes); // GUID
    data.extend_from_slice(&[0xAA, 0xBB]); // trailing reparse data
    let rp = parse_reparse_point(0x0000_0042, &data);
    let guid = rp.guid().expect("third-party reparse point carries a GUID");
    // data1 is the first little-endian u32 of the GUID.
    assert_eq!(guid.data1(), 0x0403_0201);
    // The GUID is stripped from the remaining data.
    assert_eq!(rp.data(), &[0xAA, 0xBB]);
}

#[test]
fn test_reparse_point_guid_absent_for_microsoft() {
    // Microsoft reparse points never carry a GUID even with long data.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 32]);
    assert!(rp.guid().is_none());
    assert_eq!(rp.data().len(), 32);
}
