//! The UTF-16LE decoding and splitting.

use super::*;

#[test]
fn test_decode_utf16le_valid_ascii() {
    // "test" in UTF-16LE: t=0x74, e=0x65, s=0x73, t=0x74
    let bytes = [0x74, 0x00, 0x65, 0x00, 0x73, 0x00, 0x74, 0x00];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "test");
}

#[test]
fn test_decode_utf16le_empty() {
    let bytes: [u8; 0] = [];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "");
}

#[test]
fn test_decode_utf16le_unicode() {
    // "日本" (Japan) in UTF-16LE: 日=0x65E5, 本=0x672C
    let bytes = [0xE5, 0x65, 0x2C, 0x67];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "日本");
}

#[test]
fn test_decode_utf16le_odd_bytes_error() {
    // Odd number of bytes should fail
    let bytes = [0x74, 0x00, 0x65];
    let result = decode_utf16le(&bytes);
    assert!(result.is_err());
}

#[test]
fn test_decode_utf16le_path_like() {
    // "C:\test" in UTF-16LE
    let bytes = [
        0x43, 0x00, // C
        0x3A, 0x00, // :
        0x5C, 0x00, // \
        0x74, 0x00, // t
        0x65, 0x00, // e
        0x73, 0x00, // s
        0x74, 0x00, // t
    ];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "C:\\test");
}

#[test]
fn test_split_utf16le_three_strings() {
    // "A\0B\0C\0" in UTF-16LE
    let data = [
        0x41, 0x00, 0x00, 0x00, // "A" + null
        0x42, 0x00, 0x00, 0x00, // "B" + null
        0x43, 0x00, 0x00, 0x00, // "C" + null
    ];
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], &[0x41, 0x00]);
    assert_eq!(parts[1], &[0x42, 0x00]);
    assert_eq!(parts[2], &[0x43, 0x00]);
}

#[test]
fn test_split_utf16le_no_trailing_null() {
    // "A\0B" — second string has no null terminator
    let data = [
        0x41, 0x00, 0x00, 0x00, // "A" + null
        0x42, 0x00, // "B" without null
    ];
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], &[0x41, 0x00]);
    assert_eq!(parts[1], &[0x42, 0x00]);
}

#[test]
fn test_split_utf16le_empty() {
    let parts = split_utf16le_null_terminated(&[])
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts, [] as [&[u8]; 0]);
}

#[test]
fn test_split_utf16le_single_null() {
    // Just a null terminator — one empty string
    let data = [0x00, 0x00];
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0], []);
}

#[test]
fn test_split_utf16le_odd_length_error() {
    // Odd number of bytes — invalid UTF-16LE
    let data = [0x41, 0x00, 0x00];
    let err = split_utf16le_null_terminated(&data).err().unwrap();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("odd number of bytes")
    ));
}

#[test]
fn test_split_utf16le_long_buffer_terminates() {
    // A multi-string buffer with explicit null terminators: asserts the
    // 2-byte-step loop walks the whole buffer and terminates promptly,
    // pinning the `i + 1 < data.len()` / `i += 2` index arithmetic.
    let mut data = Vec::new();
    for _ in 0..64 {
        data.extend_from_slice(&[0x41, 0x00, 0x00, 0x00]); // "A" + null
    }
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 64);
    for part in &parts {
        assert_eq!(*part, &[0x41, 0x00]);
    }
}

#[test]
fn test_split_utf16le_two_strings_offsets() {
    // "AB\0C\0": first string is 2 code units, splitting at byte index 4.
    // Pins start = i + 2 and the index walk position exactly.
    let data = [
        0x41, 0x00, 0x42, 0x00, 0x00, 0x00, // "AB" + null
        0x43, 0x00, 0x00, 0x00, // "C" + null
    ];
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], &[0x41, 0x00, 0x42, 0x00]);
    assert_eq!(parts[1], &[0x43, 0x00]);
}

#[test]
fn test_split_utf16le_high_byte_not_a_terminator() {
    // A single code unit U+0100 = bytes [0x00, 0x01]: the low byte is 0 but
    // the high byte is not, so it is NOT a U+0000 terminator. The genuine
    // check requires BOTH data[i] == 0 AND data[i + 1] == 0. A `data[i + 1]
    // -> data[i * 1]` (= data[i]) mutation would test data[i] twice, see
    // `0 == 0 && 0 == 0`, and wrongly split here. Asserting a single
    // non-empty string kills the `i + 1 -> i * 1` index mutation (1278).
    let data = [0x00, 0x01, 0x42, 0x00]; // U+0100 then 'B'
    let parts = split_utf16le_null_terminated(&data)
        .unwrap()
        .collect::<Vec<_>>();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0], &[0x00, 0x01, 0x42, 0x00]);
}
