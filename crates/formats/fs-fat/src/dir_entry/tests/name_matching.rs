//! The case-insensitive name comparison.

use super::*;

#[test]
fn test_ascii_eq_ignore_case_equal() {
    assert!(ascii_eq_ignore_case("hello", "hello"));
    assert!(ascii_eq_ignore_case("HELLO", "HELLO"));
    assert!(ascii_eq_ignore_case("hello", "HELLO"));
    assert!(ascii_eq_ignore_case("HELLO", "hello"));
    assert!(ascii_eq_ignore_case("HeLLo", "hEllO"));
}

#[test]
fn test_ascii_eq_ignore_case_not_equal() {
    assert!(!ascii_eq_ignore_case("hello", "world"));
    assert!(!ascii_eq_ignore_case("hello", "hello!"));
    assert!(!ascii_eq_ignore_case("hello", "hell"));
}

#[test]
fn test_ascii_eq_ignore_case_different_lengths() {
    assert!(!ascii_eq_ignore_case("short", "longer"));
    assert!(!ascii_eq_ignore_case("", "notempty"));
    assert!(ascii_eq_ignore_case("", ""));
}

#[test]
fn test_ascii_eq_ignore_case_numbers_and_special() {
    // Numbers and special chars should compare exactly
    assert!(ascii_eq_ignore_case("file123.txt", "FILE123.TXT"));
    assert!(ascii_eq_ignore_case("test_file", "TEST_FILE"));
    assert!(!ascii_eq_ignore_case("test1", "test2"));
}

#[test]
fn test_utf16_eq_ignore_case_equal() {
    let utf16: Vec<u16> = "hello".encode_utf16().collect();
    assert!(utf16_eq_ignore_ascii_case(&utf16, "hello"));
    assert!(utf16_eq_ignore_ascii_case(&utf16, "HELLO"));
    assert!(utf16_eq_ignore_ascii_case(&utf16, "HeLLo"));
}

#[test]
fn test_utf16_eq_ignore_case_not_equal() {
    let utf16: Vec<u16> = "hello".encode_utf16().collect();
    assert!(!utf16_eq_ignore_ascii_case(&utf16, "world"));
    assert!(!utf16_eq_ignore_ascii_case(&utf16, "hello!"));
}

#[test]
fn test_utf16_eq_ignore_case_different_lengths() {
    let utf16: Vec<u16> = "short".encode_utf16().collect();
    assert!(!utf16_eq_ignore_ascii_case(&utf16, "longer"));
    assert!(!utf16_eq_ignore_ascii_case(&utf16, "shor"));
}

#[test]
fn test_utf16_eq_ignore_case_empty() {
    let empty: Vec<u16> = Vec::new();
    assert!(utf16_eq_ignore_ascii_case(&empty, ""));
    assert!(!utf16_eq_ignore_ascii_case(&empty, "notempty"));
}

#[test]
fn name_matches_compares_long_name_first_then_short() {
    // Catches `name_matches -> bool with true`, `with false`, and
    // `&& -> ||`: a hit on the long name must succeed even when the
    // short name differs, and a miss on both must return false.
    let lfn: [u16; 9] = [
        0x0072, 0x0065, 0x0061, 0x0064, 0x006D, 0x0065, 0x002E, 0x0074, 0x0078,
    ]; // "readme.tx"
    let mut data = DirFileEntryData::read_from_bytes(&[0u8; DIR_ENTRY_SIZE]).unwrap();
    data.name = *b"README~1TXT"; // synthesized short name differs from LFN
    let with_lfn = FatDirEntry::with_lfn(data, &lfn, lfn.len());

    // Long-name match wins even though it's case-different.
    assert!(with_lfn.name_matches("README.TX"));
    assert!(with_lfn.name_matches("readme.tx"));
    // Mismatch on both.
    assert!(!with_lfn.name_matches("OTHER.TXT"));

    // No LFN → only short-name comparison.
    let no_lfn = build_dir_entry(b"README  TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert!(no_lfn.name_matches("readme.txt"));
    assert!(no_lfn.name_matches("README.TXT"));
    assert!(!no_lfn.name_matches("other.txt"));
}
