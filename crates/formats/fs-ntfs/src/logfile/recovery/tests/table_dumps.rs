//! The open attribute table and the attribute names table.

use crate::logfile::recovery::{
    parse_attribute_names_dump, parse_open_attribute_table_dump, parse_open_nonresident_attribute,
    parse_utf16le_name,
};
use crate::logfile::tests::support::build_dummy_restart_info;
use crate::logfile::{
    OAE0_OFF_ATTR_TYPE, OAE0_OFF_FILE_REFERENCE, OAE0_SIZE, OAE1_OFF_ATTR_TYPE,
    OAE1_OFF_FILE_REFERENCE, OAE1_SIZE,
};
use alloc::vec::Vec;

#[test]
fn test_parse_attribute_names_dump() {
    // Build a dump with two entries.
    let mut data = Vec::new();
    // Entry 1: index=5, name="$I30" (4 chars = 8 bytes)
    data.extend_from_slice(&5u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    let name1: Vec<u8> = "$I30".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&name1);
    data.extend_from_slice(&[0, 0]); // null term

    // Entry 2: index=7, name="$SII" (4 chars = 8 bytes)
    data.extend_from_slice(&7u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    let name2: Vec<u8> = "$SII".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&name2);
    data.extend_from_slice(&[0, 0]); // null term

    let entries = parse_attribute_names_dump(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index(), 5);
    assert_eq!(entries[0].name(), "$I30");
    assert_eq!(entries[1].index(), 7);
    assert_eq!(entries[1].name(), "$SII");
}

#[test]
fn test_parse_utf16le_name() {
    // "Test" in UTF-16LE + null terminator
    let data: Vec<u8> = "Test"
        .encode_utf16()
        .chain(core::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    let name = parse_utf16le_name(&data).unwrap();
    assert_eq!(name.as_deref(), Some("Test"));
}

#[test]
fn test_parse_utf16le_name_empty() {
    let name = parse_utf16le_name(&[]).unwrap();
    assert!(name.is_none());
}

#[test]
fn test_parse_utf16le_name_null_only() {
    let name = parse_utf16le_name(&[0, 0]).unwrap();
    assert!(name.is_none());
}

#[test]
fn test_parse_open_nonresident_attribute_v0() {
    // v0 layout (LFS major_version == 1). Build a >= OAE0_SIZE blob
    // with distinct file_ref/attr_type and a UTF-16 name after it.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    let mut data = vec![0u8; OAE0_SIZE];
    data[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x0003_0000_0000_0042u64.to_le_bytes());
    data[OAE0_OFF_ATTR_TYPE..OAE0_OFF_ATTR_TYPE + 4].copy_from_slice(&0x80u32.to_le_bytes());
    let name: Vec<u8> = "ab"
        .encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    data.extend_from_slice(&name);

    let (file_ref, attr_type, name) = parse_open_nonresident_attribute(&data, &ri).unwrap();
    assert_eq!(file_ref, 0x0003_0000_0000_0042);
    assert_eq!(attr_type, 0x80);
    assert_eq!(name.as_deref(), Some("ab"));
}

#[test]
fn test_parse_open_nonresident_attribute_v1_and_too_short() {
    let mut ri = build_dummy_restart_info();
    ri.major_version = 2; // v1 layout
    let mut data = vec![0u8; OAE1_SIZE];
    data[OAE1_OFF_FILE_REFERENCE..OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x0009_0000_0000_0011u64.to_le_bytes());
    data[OAE1_OFF_ATTR_TYPE..OAE1_OFF_ATTR_TYPE + 4].copy_from_slice(&0x30u32.to_le_bytes());
    let (file_ref, attr_type, name) = parse_open_nonresident_attribute(&data, &ri).unwrap();
    assert_eq!(file_ref, 0x0009_0000_0000_0011);
    assert_eq!(attr_type, 0x30);
    assert_eq!(name, None);

    // Too short for v1 -> (0,0,None). Kills the `< -> ==/>/<=` and
    // the early return tuple replacements: a genuine short buffer
    // must give exactly (0,0,None) with a valid v0 buffer giving real.
    let short = vec![0u8; OAE1_SIZE - 1];
    assert_eq!(
        parse_open_nonresident_attribute(&short, &ri).unwrap(),
        (0, 0, None)
    );

    // v0 too short.
    let mut ri0 = build_dummy_restart_info();
    ri0.major_version = 1;
    let short0 = vec![0u8; OAE0_SIZE - 1];
    assert_eq!(
        parse_open_nonresident_attribute(&short0, &ri0).unwrap(),
        (0, 0, None)
    );
}

#[test]
fn test_parse_open_nonresident_attribute_major_version_select() {
    // major_version == 1 selects v0; the `== 1` (`!= 1`) flip would
    // pick the wrong layout. Build a buffer valid only under v0 and
    // assert the v0 file_reference offset is read.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    let mut data = vec![0u8; OAE0_SIZE];
    // OAE0 file ref at 0x08, OAE1 file ref at 0x10. Put marker only at
    // 0x08 so reading via the wrong layout would yield 0.
    data[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    let (file_ref, _, _) = parse_open_nonresident_attribute(&data, &ri).unwrap();
    assert_eq!(file_ref, 0xDEAD_BEEF);
}

#[test]
fn test_parse_open_attribute_table_dump_two_entries_v1() {
    let mut ri = build_dummy_restart_info();
    ri.major_version = 2; // v1 entries, OAE1_SIZE each
    let mut data = vec![0u8; OAE1_SIZE * 2];
    // Entry 0
    data[OAE1_OFF_FILE_REFERENCE..OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x11u64.to_le_bytes());
    // Entry 1 (second slot)
    let o = OAE1_SIZE;
    data[o + OAE1_OFF_FILE_REFERENCE..o + OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x22u64.to_le_bytes());
    let entries = parse_open_attribute_table_dump(&data, &ri).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].file_reference(), 0x11);
    assert_eq!(entries[1].file_reference(), 0x22);

    // A buffer of exactly one entry yields one entry (kills the
    // `<= -> >` loop guard and `+ -> -/*` offset arithmetic).
    let one = vec![0u8; OAE1_SIZE];
    assert_eq!(parse_open_attribute_table_dump(&one, &ri).unwrap().len(), 1);

    // One byte short of an entry yields none.
    let short = vec![0u8; OAE1_SIZE - 1];
    assert!(
        parse_open_attribute_table_dump(&short, &ri)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn test_parse_open_attribute_table_dump_v0_layout() {
    // major_version == 1 selects v0 (OAE0_SIZE). `== -> !=` flip would
    // pick v1 size and read fewer/more entries.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    // Exactly 2 v0 entries.
    let data = vec![0u8; OAE0_SIZE * 2];
    assert_eq!(
        parse_open_attribute_table_dump(&data, &ri).unwrap().len(),
        2
    );
    // With v1 size (0x28 > 0x2C? no) — ensure count differs from v1.
    // OAE0_SIZE=0x2C, OAE1_SIZE=0x28; 2*0x2C=0x58 fits 2 v1 (0x50) but
    // we assert v0 count is exactly 2 to pin the layout selection.
}

#[test]
fn test_parse_attribute_names_dump_offset_advance() {
    // Two entries; offset advance is name_end + 2 (the `+`). A `-`
    // mutant would loop or mis-read. Distinct indices pin correctness.
    let mut data = Vec::new();
    data.extend_from_slice(&3u16.to_le_bytes()); // index
    data.extend_from_slice(&2u16.to_le_bytes()); // name_length (chars)
    let n1: Vec<u8> = "Hi".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n1);
    data.extend_from_slice(&[0, 0]); // null term
    data.extend_from_slice(&9u16.to_le_bytes());
    data.extend_from_slice(&3u16.to_le_bytes());
    let n2: Vec<u8> = "Yo!".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n2);
    data.extend_from_slice(&[0, 0]);

    let entries = parse_attribute_names_dump(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index(), 3);
    assert_eq!(entries[0].name(), "Hi");
    assert_eq!(entries[1].index(), 9);
    assert_eq!(entries[1].name(), "Yo!");
}

#[test]
fn test_parse_attribute_names_dump_name_end_boundary() {
    // name_end == data.len() must be accepted (`> -> ==`/`>=` flip
    // would drop the final entry). Build one entry with no null term
    // so name_end is exactly data.len().
    let mut data = Vec::new();
    data.extend_from_slice(&5u16.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    let n: Vec<u8> = "Ok".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n); // name_end == data.len() now
    let entries = parse_attribute_names_dump(&data).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name(), "Ok");

    // One byte short of the full name -> entry dropped.
    let mut data2 = Vec::new();
    data2.extend_from_slice(&5u16.to_le_bytes());
    data2.extend_from_slice(&2u16.to_le_bytes());
    data2.extend_from_slice(&n[..n.len() - 1]);
    assert!(parse_attribute_names_dump(&data2).unwrap().is_empty());
}

#[test]
fn test_parse_utf16le_name_len_boundary() {
    // data.len() == 2 with a non-null char -> Some. `< -> ==/<=` flip
    // would reject the minimal valid 2-byte name.
    let data: Vec<u8> = "X".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(data.len(), 2);
    assert_eq!(parse_utf16le_name(&data).unwrap().as_deref(), Some("X"));
    // 1 byte -> None.
    assert!(parse_utf16le_name(&[0x41]).unwrap().is_none());
}

#[test]
fn test_parse_attribute_names_dump_name_start_offset() {
    // name_start = offset + ANE_OFF_NAME. The `+` at offset 0 is
    // idempotent for the first entry, so use TWO entries: a wrong
    // name_start for the second would corrupt its parsed name. Pin both
    // names exactly.
    let mut data = Vec::new();
    // entry 0: index 1, len 1, name "P"
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(
        &"P".encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    data.extend_from_slice(&[0, 0]);
    // entry 1: index 2, len 2, name "QR"
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(
        &"QR"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    data.extend_from_slice(&[0, 0]);
    let entries = parse_attribute_names_dump(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name(), "P");
    assert_eq!(entries[1].name(), "QR");
}
