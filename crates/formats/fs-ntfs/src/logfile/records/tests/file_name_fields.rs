//! The `$FILE_NAME` fields of a log payload.

use crate::logfile::records::parse_file_name_fields;
use crate::logfile::tests::support::build_file_name_blob;
use crate::logfile::{FN_FIXED_SIZE, FN_OFF_FILE_ATTRIBUTES, FN_OFF_NAME_LENGTH};
use alloc::vec::Vec;

const TEST_FN_ERR_TRUNCATED: &str = "log payload: filename_truncated";

const TEST_FN_ERR_NAME_ZERO: &str = "log payload: filename_name_length_zero";

const TEST_FN_ERR_NAME_EXCEEDS: &str = "log payload: filename_name_exceeds_key";

#[test]
fn test_parse_file_name_fields_valid() {
    let name: Vec<u16> = "test.txt".encode_utf16().collect();
    let blob = build_file_name_blob(0x0001_0000_0000_0005, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.parent_directory_reference(), 0x0001_0000_0000_0005);
    assert_eq!(fields.parent_mft_record_number(), 5);
    assert_eq!(fields.creation_time(), 1000);
    assert_eq!(fields.modification_time(), 2000);
    assert_eq!(fields.mft_record_modification_time(), 3000);
    assert_eq!(fields.access_time(), 4000);
    assert_eq!(fields.allocated_size(), 4096);
    assert_eq!(fields.data_size(), 1234);
    assert_eq!(fields.file_attributes(), 0x20);
    assert!(!fields.is_directory());
    assert_eq!(fields.namespace(), 1);
    assert_eq!(fields.name_string().unwrap(), "test.txt");
}

#[test]
fn test_parse_file_name_fields_directory() {
    let name: Vec<u16> = "Dir".encode_utf16().collect();
    let mut blob = build_file_name_blob(0x0002_0000_0000_000A, &name, 3);
    blob[FN_OFF_FILE_ATTRIBUTES..FN_OFF_FILE_ATTRIBUTES + 4]
        .copy_from_slice(&0x10u32.to_le_bytes());
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert!(fields.is_directory());
    assert_eq!(fields.namespace(), 3);
}

#[test]
fn test_parse_file_name_fields_truncated() {
    let blob = vec![0u8; FN_FIXED_SIZE - 1];
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_truncated"));
}

#[test]
fn test_parse_file_name_fields_name_length_zero() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 2];
    blob[FN_OFF_NAME_LENGTH] = 0;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_length_zero"));
}

#[test]
fn test_parse_file_name_fields_name_exceeds() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 4];
    blob[FN_OFF_NAME_LENGTH] = 100;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_exceeds_key"));
}

#[test]
fn test_log_file_name_fields_name_slice_distinct() {
    // name() returns the genuine UTF-16 slice (not empty / [0] / [1]).
    let name: Vec<u16> = "AB".encode_utf16().collect(); // [0x41, 0x42]
    let blob = build_file_name_blob(5, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.name(), &[0x41u16, 0x42u16]);
}

#[test]
fn test_parse_file_name_fields_size_boundary() {
    // Exactly FN_FIXED_SIZE bytes with name_length 0 -> name_zero
    // error (passes the `< FN_FIXED_SIZE` check). `<=` would treat
    // an exactly-sized buffer as truncated.
    let mut blob = vec![0u8; FN_FIXED_SIZE];
    blob[FN_OFF_NAME_LENGTH] = 0;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_length_zero"));

    // One byte short -> truncated.
    let blob = vec![0u8; FN_FIXED_SIZE - 1];
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_truncated"));
}

#[test]
fn test_parse_file_name_fields_name_byte_len_multiply() {
    // name_length = 3 -> byte_len must be 6 (3*2). With `+` it would
    // be 5, with `/` it would be 1; both would pass the bounds check
    // when the real `*2` does not. Make data exactly large enough for
    // 3 chars: FN_FIXED_SIZE + 6. A `+` (=5) or `/` (=1) mutant would
    // still parse, but we instead make data 1 byte short of 6 chars'
    // worth so the genuine `*2` rejects while `+`/`/` would accept.
    let mut blob = vec![0u8; FN_FIXED_SIZE + 5]; // room for 2.5 chars
    blob[FN_OFF_NAME_LENGTH] = 3; // claims 3 chars => needs 6 bytes
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    // `* 2` => 6 > 5 => exceeds. `+ 2` => 5, not > 5 => would parse.
    // `/ 2` => 1, not > 5 => would parse. So only the genuine op errors.
    assert!(err.to_string().contains("filename_name_exceeds_key"));

    // And the exactly-fitting case parses with the genuine `*2`.
    let name: Vec<u16> = "abc".encode_utf16().collect();
    let blob = build_file_name_blob(1, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.name_string().unwrap(), "abc");
}
