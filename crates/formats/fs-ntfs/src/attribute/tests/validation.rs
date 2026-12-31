//! The checks of the attribute header fields.

use super::support::{
    FIRST_ATTRIBUTE_OFFSET, RECORD_POSITION, RECORD_SIZE, file, make_file_record,
    non_resident_attribute, open, resident_attribute,
};
use super::*;
use crate::file::synthetic::Geometry;
use crate::ntfs::Ntfs;
use crate::structured_values::NtfsStandardInformation;
use alloc::vec::Vec;
use fsmnt_testkit::Cursor;

/// Builds an image with the attribute placed at a custom `offset`
/// within the FILE record (rather than `FIRST_ATTRIBUTE_OFFSET`), so
/// tests can drive a chosen `remaining_length` for boundary checks.
fn open_at(offset: usize, attr: &[u8]) -> (Ntfs, Cursor<Vec<u8>>) {
    let mut record = make_file_record(&[]);
    record[20..22].copy_from_slice(
        &u16::try_from(offset)
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // first_attribute_offset
    record[offset..offset + attr.len()].copy_from_slice(attr);
    // Restore the per-sector update-sequence slots in case the attribute
    // overlapped them, so the FILE record still passes USA fixup.
    let usn = 0x0001u16;
    record[510..512].copy_from_slice(&usn.to_le_bytes());
    record[1022..1024].copy_from_slice(&usn.to_le_bytes());
    let mut data =
        vec![0u8; usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE];
    data[0..512].copy_from_slice(&Geometry::default().boot_sector());
    data[usize::try_from(RECORD_POSITION).expect("test value fits usize")
        ..usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE]
        .copy_from_slice(&record);
    (
        Ntfs::new(&mut Cursor::new(data.clone())).unwrap(),
        Cursor::new(data),
    )
}

/// Extracts the `expected`/`actual` fields of an `InvalidAttributeLength`.
fn invalid_length_fields(err: &NtfsError) -> (usize, usize) {
    match err {
        NtfsError::InvalidAttributeLength {
            expected, actual, ..
        } => (*expected, *actual),
        other => panic!("expected InvalidAttributeLength, got {other:?}"),
    }
}

#[test]
fn synthetic_validate_attribute_length_too_short_fires_header_check() {
    // remaining_length(16) < ATTRIBUTE_HEADER_SIZE(16) is false at the
    // boundary, so the header check is skipped and the
    // type-min check fires instead: the error reports
    // expected = RESIDENT_ATTRIBUTE_MIN_SIZE (23), not 16. A `<= ` or
    // `==` mutation would fire the header check, reporting
    // expected = 16.
    let mut attr = vec![0u8; 16];
    attr[0..4].copy_from_slice(&NtfsAttributeType::Data.as_u32().to_le_bytes());
    attr[4..8].copy_from_slice(&16u32.to_le_bytes()); // attribute_length = 16
    attr[8] = 0; // resident
    let offset = RECORD_SIZE - 16; // remaining_length == 16
    let (ntfs, mut fs) = open_at(offset, &attr);
    let file = file(&ntfs, &mut fs);
    let err = NtfsAttribute::new(&file, offset, None).unwrap_err();
    let (expected, _) = invalid_length_fields(&err);
    assert_eq!(expected, RESIDENT_ATTRIBUTE_MIN_SIZE);
}

#[test]
fn synthetic_validate_attribute_length_at_header_size_fires_type_min() {
    // attribute_length(16) < ATTRIBUTE_HEADER_SIZE(16) is false at the
    // boundary, so validation proceeds to the type-min check
    // reporting expected = 23. A `<=`/`==` mutation
    // would fire the header check, reporting expected = 16.
    let mut attr_bytes = resident_attribute(b"abcdefgh", 0, &[]);
    attr_bytes[4..8].copy_from_slice(&16u32.to_le_bytes()); // attribute_length = 16
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let err = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap_err();
    let (expected, actual) = invalid_length_fields(&err);
    assert_eq!(expected, RESIDENT_ATTRIBUTE_MIN_SIZE);
    assert_eq!(actual, 16);
}

#[test]
fn synthetic_validate_attribute_length_equal_to_remaining_passes() {
    // attribute_length(968) > remaining_length(968) is false at the
    // boundary, so the attribute is accepted. A `>=`
    // mutation would reject it.
    let remaining = RECORD_SIZE - FIRST_ATTRIBUTE_OFFSET; // 968
    let mut attr = vec![0u8; remaining];
    attr[0..4].copy_from_slice(&NtfsAttributeType::Data.as_u32().to_le_bytes());
    attr[4..8].copy_from_slice(
        &u32::try_from(remaining)
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // == remaining
    attr[8] = 0; // resident
    attr[20..22].copy_from_slice(&24u16.to_le_bytes()); // value_offset
    let (ntfs, mut fs) = open_at(FIRST_ATTRIBUTE_OFFSET, &attr);
    let file = file(&ntfs, &mut fs);
    let parsed = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(
        usize::try_from(parsed.attribute_length()).expect("test attribute length fits usize"),
        remaining
    );
}

#[test]
fn synthetic_validate_attribute_length_exceeds_remaining_rejected() {
    // attribute_length(969) > remaining_length(968) => Err,
    // reporting expected = attribute_length, actual = remaining.
    let remaining = RECORD_SIZE - FIRST_ATTRIBUTE_OFFSET; // 968
    let mut attr_bytes = resident_attribute(b"a", 0, &[]);
    attr_bytes[4..8].copy_from_slice(
        &u32::try_from(remaining + 1)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let err = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap_err();
    let (expected, actual) = invalid_length_fields(&err);
    assert_eq!(expected, remaining + 1);
    assert_eq!(actual, remaining);
}

#[test]
fn synthetic_validate_attribute_length_below_type_min_rejected() {
    // attribute_length(18) < RESIDENT_ATTRIBUTE_MIN_SIZE(23) => Err,
    // reporting expected = 23.
    let mut attr_bytes = resident_attribute(b"abcd", 0, &[]);
    attr_bytes[4..8].copy_from_slice(&18u32.to_le_bytes()); // 16 <= 18 < 23
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let err = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap_err();
    let (expected, actual) = invalid_length_fields(&err);
    assert_eq!(expected, RESIDENT_ATTRIBUTE_MIN_SIZE);
    assert_eq!(actual, 18);
}

#[test]
fn synthetic_validate_attribute_length_accepts_exact_min() {
    // attribute_length exactly == RESIDENT_ATTRIBUTE_MIN_SIZE (23) is
    // NOT below it, so validation passes (`<` boundary). A
    // `<=` mutation would reject the attribute.
    let mut attr_bytes = resident_attribute(b"a", 0, &[]); // 25 bytes
    attr_bytes[4..8].copy_from_slice(
        &u32::try_from(RESIDENT_ATTRIBUTE_MIN_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let parsed = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(
        usize::try_from(parsed.attribute_length()).expect("test attribute length fits usize"),
        RESIDENT_ATTRIBUTE_MIN_SIZE
    );
}

#[test]
fn synthetic_validate_name_sizes_rejects_bad_offset() {
    // name_offset >= attribute_length => InvalidAttributeNameOffset.
    // Build a resident attr then corrupt name_offset.
    let name = [u16::from(b'X')];
    let mut attr_bytes = resident_attribute(b"v", 0, &name);
    let attr_len = u16::try_from(attr_bytes.len()).expect("test value fits u16");
    // name_offset field at byte 10..12; set it past the attribute.
    attr_bytes[10..12].copy_from_slice(&(attr_len + 10).to_le_bytes());
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    let err = attr.name().unwrap_err();
    assert!(matches!(err, NtfsError::InvalidAttributeNameOffset { .. }));
}

#[test]
fn synthetic_validate_name_sizes_rejects_bad_length() {
    // name_offset valid but name_offset + name_length > attribute_length
    // => InvalidAttributeNameLength.
    let name = [u16::from(b'X'), u16::from(b'Y')];
    let mut attr_bytes = resident_attribute(b"v", 0, &name);
    // Inflate name_length (chars) at byte 9 so end exceeds the attribute.
    attr_bytes[9] = 200;
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    let err = attr.name().unwrap_err();
    assert!(matches!(err, NtfsError::InvalidAttributeNameLength { .. }));
}

#[test]
fn synthetic_validate_name_sizes_end_equal_to_length_passes() {
    // With an empty value, the name occupies the tail of the attribute:
    // name_offset + name_length == attribute_length. `end > attr_len` is
    // false at the boundary, so the name parses. A `>=`
    // mutation would reject it.
    let name = [u16::from(b'Z')];
    let attr_bytes = resident_attribute(b"", 0, &name); // 24 + 2 = 26 bytes
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(usize::from(attr.name_offset()) + attr.name_length(), 26);
    assert_eq!(attr.attribute_length(), 26);
    assert_eq!(attr.name().unwrap().to_string_lossy(), "Z");
}

#[test]
fn synthetic_validate_resident_value_sizes_rejects_bad_offset() {
    // resident_value_offset > attribute_length => Err.
    let mut attr_bytes = resident_attribute(b"vv", 0, &[]);
    let attr_len = u16::try_from(attr_bytes.len()).expect("test value fits u16");
    // value_offset field at byte 20..22.
    attr_bytes[20..22].copy_from_slice(&(attr_len + 4).to_le_bytes());
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    let err = attr.resident_value().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidResidentAttributeValueOffset { .. }
    ));
}

#[test]
fn synthetic_validate_resident_value_sizes_rejects_bad_length() {
    // value_offset + value_length > attribute_length => Err.
    let mut attr_bytes = resident_attribute(b"vv", 0, &[]);
    // value_length field at byte 16..20; inflate it.
    attr_bytes[16..20].copy_from_slice(&500u32.to_le_bytes());
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    let err = attr.resident_value().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidResidentAttributeValueLength { .. }
    ));
}

#[test]
fn synthetic_validate_resident_value_offset_equal_to_length_passes() {
    // An empty-value resident attribute has value_offset ==
    // attribute_length (both 24). `value_offset > attr_len` is false at
    // the boundary, so resident_value succeeds with an empty
    // slice. A `>=` mutation would reject it.
    let attr_bytes = resident_attribute(b"", 0, &[]); // 24 bytes, value_offset 24
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(attr.attribute_length(), 24);
    let value = attr.resident_value().unwrap();
    assert_eq!(value.data().len(), 0);
}

#[test]
fn synthetic_resident_structured_value_rejects_non_resident() {
    // resident_structured_value on a non-resident attr => Err
    // (the `!is_resident` check). Use $STANDARD_INFORMATION type so the
    // ensure_ty check passes first.
    let runs = [0x00u8];
    let mut attr_bytes = non_resident_attribute(&runs, 0, 0, 512, 512);
    attr_bytes[0..4].copy_from_slice(
        &NtfsAttributeType::StandardInformation
            .as_u32()
            .to_le_bytes(),
    );
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    let err = attr
        .resident_structured_value::<NtfsStandardInformation>()
        .unwrap_err();
    assert!(matches!(
        err,
        NtfsError::UnexpectedNonResidentAttribute { .. }
    ));
}
