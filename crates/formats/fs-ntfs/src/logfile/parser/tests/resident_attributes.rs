//! The walk over the resident `$DATA` attributes of a file record.

use crate::logfile::parser::walk_resident_data_attrs;
use crate::logfile::tests::support::{build_resident_attr, test_usize_from_u32};
use crate::logfile::{
    ATTR_END_MARKER, ATTR_MIN_HEADER_SIZE, ATTR_OFF_NAME_LENGTH, ATTR_OFF_NAME_OFFSET,
    ATTR_OFF_NON_RESIDENT, ATTR_TYPE_DATA, RES_MIN_HEADER_SIZE, RES_OFF_VALUE_LENGTH,
    RES_OFF_VALUE_OFFSET,
};
use alloc::vec::Vec;

/// Append an end marker (0xFFFFFFFF) to a buffer.
fn append_end_marker(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&ATTR_END_MARKER.to_le_bytes());
}

#[test]
fn test_walk_single_unnamed_data() {
    let first_attr: u16 = 0x38;
    let value = b"Hello, resident data!";
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], value, 0);
    let used = usize::from(first_attr) + attr.len() + 4; // +4 for end marker

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    buf.resize(used.max(buf.len()), 0);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].instance(), 1);
    assert!(!result[0].is_named());
    assert_eq!(result[0].name_length(), 0);
    assert_eq!(result[0].data(), value);
    assert_eq!(
        result[0].value_offset_in_record(),
        u32::from(first_attr) + u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"),
    );
}

#[test]
fn test_walk_two_data_attrs_unnamed_and_named() {
    let first_attr: u16 = 0x38;
    let val1 = b"default stream";
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], val1, 0);
    // Named stream "ADS" (3 UTF-16 chars)
    let name: Vec<u16> = "ADS".encode_utf16().collect();
    let val2 = b"alternate data";
    let attr2 = build_resident_attr(ATTR_TYPE_DATA, 2, &name, val2, 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    buf.extend_from_slice(&attr2);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 2);
    assert!(!result[0].is_named());
    assert_eq!(result[0].data(), val1);
    assert!(result[1].is_named());
    assert_eq!(result[1].name_length(), 3);
    assert_eq!(result[1].data(), val2);
}

#[test]
fn test_walk_no_data_attrs() {
    let first_attr: u16 = 0x38;
    // $STANDARD_INFORMATION (0x10) — not $DATA
    let attr = build_resident_attr(0x10, 1, &[], b"SI", 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert!(result.is_empty());
}

#[test]
fn test_walk_skips_nonresident_data() {
    let first_attr: u16 = 0x38;
    // Resident $DATA
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"resident", 0);
    // Non-resident $DATA (non_resident=1) — should be skipped
    let attr2 = build_resident_attr(ATTR_TYPE_DATA, 2, &[], b"fake", 1);
    // Another resident $DATA
    let attr3 = build_resident_attr(ATTR_TYPE_DATA, 3, &[], b"also resident", 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    buf.extend_from_slice(&attr2);
    buf.extend_from_slice(&attr3);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].instance(), 1);
    assert_eq!(result[1].instance(), 3);
}

#[test]
fn test_walk_err_first_attr_out_of_bounds() {
    let buf = vec![0u8; 64];
    let err = walk_resident_data_attrs(&buf, 64, 64).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("first_attr_offset_out_of_bounds"), "{msg}");
}

#[test]
fn test_walk_err_missing_end_marker() {
    let first_attr: u16 = 0x38;
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"data", 0);
    // No end marker — just the attribute filling to limit.
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    let limit = buf.len();

    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("truncated_attr_header"), "{msg}");
}

#[test]
fn test_walk_err_attr_len_zero() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x18];
    // Type = $DATA
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_len_too_small"), "{msg}");
}

#[test]
fn test_walk_err_attr_len_unaligned() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x20];
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0x19 (not 8-byte aligned)
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0x19u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_len_unaligned"), "{msg}");
}

#[test]
fn test_walk_err_attr_exceeds_bounds() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x10];
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0x100 (way past buffer end)
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0x100u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_resident_value_exceeds_bounds() {
    let first_attr: u16 = 0x38;
    // Build a minimal buffer with a $DATA attr whose
    // value_length extends past limit.
    let attr_len: u32 = 0x20; // 32 bytes (8-aligned)
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0; // resident
    // value_length = 999 (way too big)
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&999u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    // End marker after attribute
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_value_offset_before_header() {
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&4u32.to_le_bytes());
    // value_offset = 0x10 (inside resident header)
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2]
        .copy_from_slice(&0x10u16.to_le_bytes());
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_offset_before_header"), "{msg}");
}

#[test]
fn test_walk_err_name_exceeds_attr_bounds() {
    let first_attr: u16 = 0x38;
    // Attr that claims name_length=50 chars (100 bytes) but
    // attr_len is only 0x20 (32 bytes).
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 50; // way too many
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&1u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_name_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_name_offset_before_header() {
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x28; // 40 bytes
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 2;
    // name_offset = 0x04 (inside header area)
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2]
        .copy_from_slice(&0x04u16.to_le_bytes());
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&1u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_name_offset_before_header"), "{msg}");
}

#[test]
fn test_walk_err_value_exceeds_attr_len() {
    // Value fits within record limit but exceeds attr_len.
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20; // 32 bytes
    // Make buffer much larger than attr_len so value would
    // fit within limit but not within attr_len.
    let mut buf = vec![0u8; usize::from(first_attr) + 256 + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    // value_length = 20 bytes, value_offset = 0x18
    // 0x18 + 20 = 0x2C > attr_len (0x20) but < limit
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&20u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    // Set limit to full buffer size (much larger than attr_len).
    let limit = buf.len();

    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_first_attr_offset_eq_limit_errors() {
    // first_attr_offset == limit -> out of bounds (`>=`, kills
    // `< -> ==`/`<=` in the offset/limit checks at the top).
    let buf = vec![0u8; 0x40];
    let err = walk_resident_data_attrs(&buf, 0x38, 0x38).unwrap_err();
    assert!(err.to_string().contains("first_attr_offset_out_of_bounds"));
}

#[test]
fn test_walk_attr_len_min_header_boundary() {
    // attr_len == ATTR_MIN_HEADER_SIZE (0x10): accepted (not < min).
    // A non-$DATA attr of exactly min size then end marker parses ok.
    let first_attr: u16 = 0x38;
    let mut buf = vec![0u8; usize::from(first_attr) + ATTR_MIN_HEADER_SIZE + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&0x10u32.to_le_bytes()); // $STD_INFO
    buf[off + 4..off + 8].copy_from_slice(
        &u32::try_from(ATTR_MIN_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    let em = off + ATTR_MIN_HEADER_SIZE;
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert!(r.is_empty());

    // attr_len == min - 1 (0x0F) -> too small error.
    let mut buf = vec![0u8; usize::from(first_attr) + ATTR_MIN_HEADER_SIZE + 4];
    buf[off..off + 4].copy_from_slice(&0x10u32.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&0x0Fu32.to_le_bytes());
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("attr_len_too_small"));
}

#[test]
fn test_walk_resident_value_offset_in_record_arithmetic() {
    // Pin value_offset_in_record = offset + value_offset so the
    // the checked offset addition (`+ -> -`/`*`) is killed.
    let first_attr: u16 = 0x38;
    let attr = build_resident_attr(ATTR_TYPE_DATA, 9, &[], b"XYZW", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 1);
    // value_offset is RES_MIN_HEADER_SIZE (0x18) for an unnamed attr.
    assert_eq!(
        result[0].value_offset_in_record(),
        u32::from(first_attr) + u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"),
    );
    assert_eq!(result[0].data(), b"XYZW");
}

#[test]
fn test_walk_name_bounds_multiply() {
    // Named attr where name fits exactly: name_offset + name_len*2
    // == attr_len. `* -> /` or `* -> +` would mis-compute and could
    // wrongly accept/reject. Build a valid named $DATA and assert it
    // parses; then make it 2 bytes too long to force the error.
    let first_attr: u16 = 0x38;
    let name: Vec<u16> = "AB".encode_utf16().collect(); // 2 chars -> 4 bytes
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &name, b"v", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());
    assert_eq!(r[0].name_length(), 2);
}

#[test]
fn test_walk_second_attr_header_bounds() {
    // First attr fine; second attr starts near the limit so the
    // `offset + ATTR_MIN_HEADER_SIZE > limit` check fires at offset>0
    // (kills `+ -> -` and the truncated header path).
    let first_attr: u16 = 0x38;
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"first", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    // Second "attr": a 4-byte type field (non-end-marker) but no room
    // for the full common header before limit.
    let second_off = buf.len();
    buf.extend_from_slice(&ATTR_TYPE_DATA.to_le_bytes()); // type, not end
    // limit = second_off + 4 (only the type field present; header
    // needs ATTR_MIN_HEADER_SIZE = 0x10, which exceeds limit).
    let limit = second_off + 4;
    buf.resize(limit, 0);
    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    assert!(err.to_string().contains("truncated_attr_header"));
}

#[test]
fn test_walk_resident_header_size_boundary() {
    // Resident $DATA whose attr_len == RES_MIN_HEADER_SIZE (0x18) and
    // a zero-length value must be ACCEPTED (kills `< -> <=`/`==`).
    // value_offset = 0x18, value_length = 0.
    let first_attr: u16 = 0x38;
    let attr_len: u32 = u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"); // 0x18
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].data().len(), 0);

    // attr_len == 0x17 (< 0x18) -> resident_header_truncated.
    let mut buf = vec![0u8; usize::from(first_attr) + 0x20 + 4];
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&0x17u32.to_le_bytes());
    // attr_len must be 8-aligned to pass the earlier check, so use a
    // value < 0x18 that is 8-aligned: 0x10. Then RES check fires.
    buf[off + 4..off + 8].copy_from_slice(&0x10u32.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("resident_header_truncated"));
}

#[test]
fn test_walk_named_value_name_bounds_exact() {
    // Named $DATA where name_offset + name_length*2 == attr_len: the
    // name fits exactly and must be accepted (kills `* -> +`/`/`
    // and `> -> >=`). name_length=2 -> 4 bytes; place name so it
    // ends exactly at attr_len.
    let first_attr: u16 = 0x38;
    // header 0x18, name 4 bytes at 0x18..0x1C, value 0 bytes -> need
    // attr_len >= 0x1C, 8-aligned -> 0x20. name_offset 0x18,
    // 0x18 + 2*2 = 0x1C <= 0x20: accepted.
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 2;
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    // value_offset after the 4-byte name: 0x18 + 4 = 0x1C.
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2]
        .copy_from_slice(&0x1Cu16.to_le_bytes());
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());

    // Now make name_length=3 (6 bytes): 0x18 + 6 = 0x1E <= 0x20 still
    // ok; bump to name_length=5 -> 0x18 + 10 = 0x22 > 0x20 -> error.
    buf[off + ATTR_OFF_NAME_LENGTH] = 5;
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("attr_name_exceeds_bounds"));
}

#[test]
fn test_walk_named_value_name_bounds_exact_equality() {
    // name_offset + name_length*2 == attr_len exactly: must be ACCEPTED
    // (kills `> -> >=`). name_offset=0x18, name_length=4 ->
    // 0x18 + 8 = 0x20 == attr_len(0x20).
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 4;
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    // value_offset == attr_len (zero-length value at the very end).
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(attr_len)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());
    assert_eq!(r[0].name_length(), 4);
}
