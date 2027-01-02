//! The case-insensitive name comparison.

use super::*;

#[test]
fn test_ascii_eq_ignore_case_equal() {
    assert!(eq_ignore_case("hello".chars(), "hello"));
    assert!(eq_ignore_case("HELLO".chars(), "HELLO"));
    assert!(eq_ignore_case("hello".chars(), "HELLO"));
    assert!(eq_ignore_case("HELLO".chars(), "hello"));
    assert!(eq_ignore_case("HeLLo".chars(), "hEllO"));
}

#[test]
fn test_ascii_eq_ignore_case_not_equal() {
    assert!(!eq_ignore_case("hello".chars(), "world"));
    assert!(!eq_ignore_case("hello".chars(), "hello!"));
    assert!(!eq_ignore_case("hello".chars(), "hell"));
}

#[test]
fn test_ascii_eq_ignore_case_different_lengths() {
    assert!(!eq_ignore_case("short".chars(), "longer"));
    assert!(!eq_ignore_case("".chars(), "notempty"));
    assert!(eq_ignore_case("".chars(), ""));
}

#[test]
fn test_ascii_eq_ignore_case_numbers_and_special() {
    // Numbers and special chars should compare exactly
    assert!(eq_ignore_case("file123.txt".chars(), "FILE123.TXT"));
    assert!(eq_ignore_case("test_file".chars(), "TEST_FILE"));
    assert!(!eq_ignore_case("test1".chars(), "test2"));
}

#[test]
fn test_utf16_eq_ignore_case_equal() {
    let utf16: Vec<u16> = "hello".encode_utf16().collect();
    assert!(eq_ignore_case(utf16_chars(&utf16), "hello"));
    assert!(eq_ignore_case(utf16_chars(&utf16), "HELLO"));
    assert!(eq_ignore_case(utf16_chars(&utf16), "HeLLo"));
}

#[test]
fn test_utf16_eq_ignore_case_not_equal() {
    let utf16: Vec<u16> = "hello".encode_utf16().collect();
    assert!(!eq_ignore_case(utf16_chars(&utf16), "world"));
    assert!(!eq_ignore_case(utf16_chars(&utf16), "hello!"));
}

#[test]
fn test_utf16_eq_ignore_case_different_lengths() {
    let utf16: Vec<u16> = "short".encode_utf16().collect();
    assert!(!eq_ignore_case(utf16_chars(&utf16), "longer"));
    assert!(!eq_ignore_case(utf16_chars(&utf16), "shor"));
}

#[test]
fn test_utf16_eq_ignore_case_empty() {
    let empty: Vec<u16> = Vec::new();
    assert!(eq_ignore_case(utf16_chars(&empty), ""));
    assert!(!eq_ignore_case(utf16_chars(&empty), "notempty"));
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
    let with_lfn = FatDirEntry::with_lfn(data, &lfn).expect("memory");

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

#[test]
fn letters_outside_ascii_ignore_the_case() {
    assert!(eq_ignore_case("Ärger.txt".chars(), "äRGER.TXT"));
    assert!(eq_ignore_case("дом".chars(), "ДОМ"));
    // These letters have an ASCII letter or two letters as their upper case.
    assert!(!eq_ignore_case("\u{17F}".chars(), "s"));
    assert!(!eq_ignore_case("ß".chars(), "ss"));
}
