//! Tests of the `$FILE_NAME` attribute.

mod volume;

use super::*;

#[test]
fn test_namespace_is_long() {
    assert!(NtfsFileNamespace::Posix.is_long());
    assert!(NtfsFileNamespace::Win32.is_long());
    assert!(!NtfsFileNamespace::Dos.is_long());
    assert!(!NtfsFileNamespace::Win32AndDos.is_long());
}

#[test]
fn test_namespace_is_dos_compatible() {
    assert!(!NtfsFileNamespace::Posix.is_dos_compatible());
    assert!(!NtfsFileNamespace::Win32.is_dos_compatible());
    assert!(NtfsFileNamespace::Dos.is_dos_compatible());
    assert!(NtfsFileNamespace::Win32AndDos.is_dos_compatible());
}

#[test]
fn test_namespace_is_combined() {
    assert!(!NtfsFileNamespace::Posix.is_combined());
    assert!(!NtfsFileNamespace::Win32.is_combined());
    assert!(!NtfsFileNamespace::Dos.is_combined());
    assert!(NtfsFileNamespace::Win32AndDos.is_combined());
}

#[test]
fn file_name_ref_from_raw_bytes() {
    // Build a minimal $FILE_NAME structure:
    //   FileNameHeader (66 bytes) + UTF-16LE name "AB" (4 bytes)
    let mut buf = [0u8; FILE_NAME_MIN_SIZE + 4];

    // parent_directory_reference (8 bytes) — MFT record 5, seq 1
    buf[0..6].copy_from_slice(&5u64.to_le_bytes()[..6]);
    buf[6..8].copy_from_slice(&1u16.to_le_bytes());

    // Skip timestamps (8*4 = 32 bytes at offset 8..40) and
    // allocated_size/data_size (16 bytes at 40..56) — all zeros.

    // file_attributes at offset 56 — IS_DIRECTORY
    buf[56..60].copy_from_slice(&0x1000_0000u32.to_le_bytes());

    // reparse_point_tag at offset 60 — 0
    // name_length at offset 64
    buf[64] = 2; // 2 UTF-16 code units
    // namespace at offset 65
    buf[65] = NtfsFileNamespace::Win32.on_disk_value();

    // UTF-16LE name "AB" at offset 66
    buf[66] = b'A';
    buf[67] = 0;
    buf[68] = b'B';
    buf[69] = 0;

    let r = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none()).expect("valid $FILE_NAME ref");
    assert_eq!(r.name(), "AB");
    assert_eq!(r.namespace(), NtfsFileNamespace::Win32);
    assert!(r.is_directory());
    assert_eq!(r.name_length(), 4); // 2 code units * 2 bytes
    assert_eq!(r.parent_directory_reference().file_record_number(), 5,);
}

#[test]
fn file_name_ref_rejects_truncated() {
    let buf = [0u8; FILE_NAME_MIN_SIZE - 1];
    let result = NtfsFileNameRef::from_slice(&buf, NtfsPosition::new(0x100));
    assert!(result.is_err());
}

#[test]
fn file_name_ref_rejects_bad_namespace() {
    let mut buf = [0u8; FILE_NAME_MIN_SIZE + 2];
    buf[64] = 1; // name_length = 1
    buf[65] = 4; // invalid namespace
    buf[66] = b'X';
    buf[67] = 0;

    let result = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none());
    assert!(result.is_err());
}

/// Builds a `$FILE_NAME` attribute byte buffer for synthetic tests.
///
/// Layout (MS-FSCC 2.4.7-style $`FILE_NAME)`:
/// - 0..8   `parent_directory_reference`
/// - 8..40  four 8-byte NTFS timestamps (left zero)
/// - 40..48 `allocated_size`
/// - 48..56 `data_size`
/// - 56..60 `file_attributes`
/// - 60..64 `reparse_point_tag`
/// - 64     `name_length` (UTF-16 code units)
/// - 65     namespace
/// - 66..   UTF-16LE name
fn build_file_name(
    parent: u64,
    allocated_size: u64,
    data_size: u64,
    file_attributes: u32,
    reparse_tag: u32,
    namespace: u8,
    name: &str,
) -> Vec<u8> {
    let name_units: Vec<u16> = name.encode_utf16().collect();
    let mut buf = vec![0u8; FILE_NAME_HEADER_SIZE];
    buf[0..8].copy_from_slice(&parent.to_le_bytes());
    buf[40..48].copy_from_slice(&allocated_size.to_le_bytes());
    buf[48..56].copy_from_slice(&data_size.to_le_bytes());
    buf[56..60].copy_from_slice(&file_attributes.to_le_bytes());
    buf[60..64].copy_from_slice(&reparse_tag.to_le_bytes());
    buf[64] = u8::try_from(name_units.len()).expect("test value fits u8");
    buf[65] = namespace;
    for unit in &name_units {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    buf
}

#[test]
fn test_file_name_accessors_from_synthetic_bytes() {
    // Distinct, non-default field values so accessor mutants flip.
    let buf = build_file_name(
        0x0102_0304_0506, // parent (6 bytes meaningful)
        0x1111_2222_3333_4444,
        0x0AAA_BBBB_CCCC_DDDD,
        0x1000_0000, // IS_DIRECTORY
        0xDEAD_BEEF, // reparse_point_tag
        NtfsFileNamespace::Win32.on_disk_value(),
        "hi",
    );
    let fname = NtfsFileName::from_bytes_for_test(&buf);

    assert_eq!(fname.allocated_size(), 0x1111_2222_3333_4444);
    assert_eq!(fname.data_size(), 0x0AAA_BBBB_CCCC_DDDD);
    assert!(fname.is_directory());
    // name_length = 2 code units * 2 bytes = 4.
    assert_eq!(fname.name_length(), 4);
    assert_eq!(fname.reparse_point_tag(), 0xDEAD_BEEF);
    assert_eq!(fname.namespace(), NtfsFileNamespace::Win32);
    assert_eq!(fname.name(), "hi");
    assert_eq!(
        fname.parent_directory_reference().file_record_number(),
        0x0102_0304_0506
    );
}

#[test]
fn test_file_name_not_directory() {
    // file_attributes without IS_DIRECTORY: is_directory must be false.
    let buf = build_file_name(5, 0, 0, 0x0000_0020, 0, 0, "x");
    let fname = NtfsFileName::from_bytes_for_test(&buf);
    assert!(!fname.is_directory());
}

#[test]
fn test_file_name_length_three_units() {
    // 3 code units * 2 = 6 bytes. Distinguishes name_length from 0/1 and
    // pins the `* size_of::<u16>()` multiply (vs / which would give 1).
    let buf = build_file_name(
        5,
        0,
        0,
        0,
        0,
        NtfsFileNamespace::Posix.on_disk_value(),
        "abc",
    );
    let fname = NtfsFileName::from_bytes_for_test(&buf);
    assert_eq!(fname.name_length(), 6);
    assert_eq!(fname.name(), "abc");
}

#[test]
fn test_file_name_validate_length_rejects_when_total_exceeds_declared() {
    // The buffer physically holds the full 4-code-unit name (header + 8
    // bytes), but the DECLARED value_length is too small to contain it.
    // validate_name_length compares total_size (66 + 8 = 74) against the
    // declared data_size; passing value_length = 70 makes total_size > 70
    // -> Err. Crucially, the buffer itself is large enough that read_name
    // would SUCCEED if validation were skipped, so a
    // `validate_name_length -> Ok(())` mutant would let parsing succeed.
    // This kills both the `-> Ok(())` mutant and the `> -> <` boundary.
    let buf = build_file_name(
        5,
        0,
        0,
        0,
        0,
        NtfsFileNamespace::Win32.on_disk_value(),
        "ABCD",
    );
    assert_eq!(buf.len(), FILE_NAME_HEADER_SIZE + 8);
    let position = NtfsPosition::none();
    let mut cursor = ReadOnlyCursor::new(&buf);
    // Declare a value_length smaller than the real total size.
    let result = NtfsFileName::new(&mut cursor, position, 70);
    assert!(matches!(
        result,
        Err(NtfsError::InvalidStructuredValueSize { .. })
    ));
}

#[test]
fn test_file_name_validate_length_accepts_when_total_below_declared() {
    // total_size (66 + 2 = 68) is strictly LESS than the declared
    // value_length (100). The original `>` is false -> accepted. A `> -> <`
    // mutant would see `68 < 100` true -> reject, so a successful parse
    // here kills `> -> <`. The buffer holds the 1-code-unit name.
    let buf = build_file_name(5, 0, 0, 0, 0, NtfsFileNamespace::Win32.on_disk_value(), "Z");
    let position = NtfsPosition::none();
    let mut cursor = ReadOnlyCursor::new(&buf);
    let fname = NtfsFileName::new(&mut cursor, position, 100).unwrap();
    assert_eq!(fname.name(), "Z");
    assert_eq!(fname.name_length(), 2);
}

#[test]
fn test_file_name_validate_length_accepts_exact_fit() {
    // The minimal valid case: header + exactly the declared name bytes,
    // total_size == data_size. Boundary for `total_size > data_size`.
    let buf = build_file_name(5, 0, 0, 0, 0, NtfsFileNamespace::Win32.on_disk_value(), "Z");
    // value_length is exactly header + 2 bytes for one code unit.
    assert_eq!(buf.len(), FILE_NAME_HEADER_SIZE + 2);
    let fname = NtfsFileName::from_bytes_for_test(&buf);
    assert_eq!(fname.name(), "Z");
    assert_eq!(fname.name_length(), 2);
}

#[test]
fn test_file_name_rejects_bad_namespace() {
    // namespace byte = 5 is outside 0..=3; validate_namespace must fail.
    let mut buf = build_file_name(5, 0, 0, 0, 0, 1, "q");
    buf[65] = 5;
    let position = NtfsPosition::none();
    let mut cursor = ReadOnlyCursor::new(&buf);
    let result = NtfsFileName::new(
        &mut cursor,
        position,
        u64::try_from(buf.len()).expect("test buffer length fits u64"),
    );
    assert!(matches!(
        result,
        Err(NtfsError::UnsupportedFileNamespace { actual: 5, .. })
    ));
}

#[test]
fn test_file_name_long_name_near_max() {
    // A 200-code-unit name (400 bytes) exercises NAME_MAX_SIZE capacity
    // (510 bytes). A mutated NAME_MAX_SIZE of 127 (`* -> /`) would make
    // the backing ArrayVec too small and panic; the genuine constant
    // (255 * 2 = 510) accommodates it.
    let name: String = std::iter::repeat_n('a', 200).collect();
    let buf = build_file_name(
        5,
        0,
        0,
        0,
        0,
        NtfsFileNamespace::Posix.on_disk_value(),
        &name,
    );
    let fname = NtfsFileName::from_bytes_for_test(&buf);
    assert_eq!(fname.name_length(), 400);
    assert_eq!(fname.name().to_string_lossy().len(), 200);
}

#[test]
fn test_file_name_ref_directory_flag_false() {
    // NtfsFileNameRef::is_directory must reflect the absence of the flag.
    let buf = build_file_name(
        5,
        0,
        0,
        0x0000_0020,
        0,
        NtfsFileNamespace::Win32.on_disk_value(),
        "AB",
    );
    let r = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none()).unwrap();
    assert!(!r.is_directory());
}

#[test]
fn test_file_name_ref_name_bytes_and_length() {
    // name_bytes returns the genuine UTF-16LE slice (not empty / [0] / [1]).
    // Use a 3-code-unit name so name_length is 3 * 2 = 6, distinct from
    // 3 + 2 = 5 and 3 / 2 = 1 — pinning the `* size_of::<u16>()` multiply.
    let buf = build_file_name(
        5,
        0,
        0,
        0,
        0,
        NtfsFileNamespace::Win32.on_disk_value(),
        "ABC",
    );
    let r = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none()).unwrap();
    assert_eq!(r.name_bytes(), &[b'A', 0, b'B', 0, b'C', 0]);
    assert_eq!(r.name_length(), 6);
}

#[test]
fn test_file_name_ref_rejects_zero_name_length() {
    // name_length = 0 -> name_len (0) < size_of::<u16>() (2), rejected.
    // Pins the `name_len < mem::size_of::<u16>()` lower-bound check.
    let mut buf = build_file_name(5, 0, 0, 0, 0, NtfsFileNamespace::Win32.on_disk_value(), "A");
    buf[64] = 0; // zero code units
    let result = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none());
    assert!(result.is_err());
}

#[test]
fn test_file_name_ref_rejects_name_past_remainder() {
    // name_length claims more bytes than the remainder holds -> rejected.
    // Pins `name_len > remainder.len()`. The error's `expected` field is
    // FILE_NAME_HEADER_SIZE + name_len = 66 + 200 = 266; asserting it
    // exactly kills the `+ -> *` mutation (which would compute 66 * 200).
    let mut buf = build_file_name(
        5,
        0,
        0,
        0,
        0,
        NtfsFileNamespace::Win32.on_disk_value(),
        "AB",
    );
    buf[64] = 100; // 100 code units = 200 bytes, far past the 4-byte name
    let result = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none());
    match result {
        Err(NtfsError::InvalidStructuredValueSize { expected, .. }) => {
            assert_eq!(
                expected,
                u64::try_from(FILE_NAME_HEADER_SIZE + 200).expect("test expected size fits u64")
            );
        }
        other => panic!("expected InvalidStructuredValueSize, got {other:?}"),
    }
}

#[test]
fn test_file_name_ref_exact_min_size_accepted() {
    // slice.len() == FILE_NAME_MIN_SIZE must be accepted (boundary for
    // `slice.len() < FILE_NAME_MIN_SIZE`).
    let buf = build_file_name(5, 0, 0, 0, 0, NtfsFileNamespace::Win32.on_disk_value(), "A");
    assert_eq!(buf.len(), FILE_NAME_MIN_SIZE);
    let r = NtfsFileNameRef::from_slice(&buf, NtfsPosition::none()).unwrap();
    assert_eq!(r.name(), "A");
}

#[cfg(feature = "arbitrary")]
#[test]
fn test_namespace_arbitrary_index_modulo() {
    use arbitrary::{Arbitrary, Unstructured};

    // `arbitrary` reads a usize (8 bytes LE on 64-bit) then indexes
    // `variants[index % 4]`. Choosing index values 0..7 and asserting the
    // exact variant pins `index % variants.len()` (vs / or +, which would
    // panic with out-of-bounds or pick the wrong variant).
    let expected = [
        NtfsFileNamespace::Posix,       // 0 % 4
        NtfsFileNamespace::Win32,       // 1 % 4
        NtfsFileNamespace::Dos,         // 2 % 4
        NtfsFileNamespace::Win32AndDos, // 3 % 4
        NtfsFileNamespace::Posix,       // 4 % 4
        NtfsFileNamespace::Win32,       // 5 % 4
        NtfsFileNamespace::Dos,         // 6 % 4
        NtfsFileNamespace::Win32AndDos, // 7 % 4
    ];
    for (index, want) in expected.iter().enumerate() {
        let bytes = index.to_le_bytes();
        let mut u = Unstructured::new(&bytes);
        let got = NtfsFileNamespace::arbitrary(&mut u).unwrap();
        assert_eq!(got, *want, "index {index} produced wrong namespace");
    }
}

#[cfg(feature = "arbitrary")]
#[test]
fn test_file_name_arbitrary_clamps_name_length() {
    use arbitrary::{Arbitrary, Unstructured};

    // Construct a header whose name_length byte is 5, with namespace 9
    // (clamped to 9 % 4 = 1 = Win32). The generated name_len is
    // name_chars * size_of::<u16>() = 5 * 2 = 10 bytes; supply enough
    // trailing bytes. This pins the `%= 4`, `clamp`, and `* size_of`
    // arithmetic in the NtfsFileName arbitrary impl.
    let mut bytes = vec![0u8; FILE_NAME_HEADER_SIZE];
    bytes[64] = 5; // name_length code units
    bytes[65] = 9; // namespace -> 9 % 4 = 1
    bytes.extend_from_slice(&[0xAB; 32]); // ample bytes for the name body
    let mut u = Unstructured::new(&bytes);
    let fname = NtfsFileName::arbitrary(&mut u).unwrap();
    assert_eq!(fname.namespace(), NtfsFileNamespace::Win32);
    // 5 code units -> name_length() == 10 bytes.
    assert_eq!(fname.name_length(), 10);
    // The actual name body holds name_chars * size_of::<u16>() = 10 bytes.
    // The U16StrLe tuple field exposes the raw byte slice; its length is
    // the generated `name_len`. A `* -> +` mutation would push 7 bytes and
    // `* -> /` would push 2, so asserting 10 kills both.
    assert_eq!(fname.name().0.len(), 10);
}
