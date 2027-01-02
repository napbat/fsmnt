//! The accessors of `FatDirEntry`.

mod data;

use super::*;

#[test]
fn dir_entry_has_long_name_distinguishes_empty_buffer() {
    // Catches `has_long_name -> bool with true`, `with false`, and
    // `delete !` — all three need both branches asserted.
    let no_lfn = build_dir_entry(b"TEST    TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert!(!no_lfn.has_long_name());

    let lfn_chars: [u16; 3] = [0x0048, 0x0069, 0x0021]; // "Hi!"
    let mut data = DirFileEntryData::read_from_bytes(&[0u8; DIR_ENTRY_SIZE]).unwrap();
    data.name = *b"TEST    TXT";
    let with_lfn = FatDirEntry::with_lfn(data, &lfn_chars).expect("memory");
    assert!(with_lfn.has_long_name());
}

#[test]
fn dir_entry_long_name_utf16_returns_buffer_contents() {
    // Catches `long_name_utf16 -> &[u16] with Vec::leak(...)` for empty,
    // [0], or [1]: a non-trivial buffer with distinct values forces
    // each substitution to be observable.
    let lfn_chars: [u16; 5] = [0x0044, 0x0065, 0x0073, 0x006B, 0x0021]; // "Desk!"
    let mut data = DirFileEntryData::read_from_bytes(&[0u8; DIR_ENTRY_SIZE]).unwrap();
    data.name = *b"DESK    TXT";
    let entry = FatDirEntry::with_lfn(data, &lfn_chars).expect("memory");
    assert_eq!(entry.long_name_utf16(), &lfn_chars[..]);

    // Empty buffer when there's no LFN.
    let no_lfn = build_dir_entry(b"TEST    TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(no_lfn.long_name_utf16(), []);
}

#[test]
fn dir_entry_is_volume_id_excludes_lfn_attribute_mask() {
    // Catches `is_volume_id -> bool with false`: a true volume label
    // must be detected, and an LFN entry (which has VOLUME_ID bit set
    // as part of 0x0F) must not.
    let vol = build_dir_entry(b"MY VOLUME  ", 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    assert!(vol.is_volume_id());

    let lfn_only = build_dir_entry(b"           ", 0x0F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    assert!(!lfn_only.is_volume_id());

    let regular = build_dir_entry(b"FILE    TXT", 0x20, 0, 0, 2, 100, 0, 0, 0, 0, 0, 0);
    assert!(!regular.is_volume_id());
}

#[test]
fn dir_entry_file_size_returns_field_value() {
    // Catches `file_size -> u32 with 0` and `with 1` — both constants
    // are ruled out by a non-zero, non-one assertion.
    let entry = build_dir_entry(b"TEST    TXT", 0x20, 0, 0, 2, 0xDEAD_BEEF, 0, 0, 0, 0, 0, 0);
    assert_eq!(entry.file_size(), 0xDEAD_BEEF);

    let small = build_dir_entry(b"TEST    TXT", 0x20, 0, 0, 2, 42, 0, 0, 0, 0, 0, 0);
    assert_eq!(small.file_size(), 42);

    let empty = build_dir_entry(b"TEST    TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(empty.file_size(), 0);
}

#[test]
fn dir_entry_first_cluster_combines_high_and_low_words() {
    // Catches `replace | with ^` on `first_cluster`: the high/low
    // bits chosen so `|` and `^` differ. high=0x0001, low=0x0001 →
    // `|` gives 0x0001_0001, `^` gives 0x0001_0001 (same — bad test).
    // Use non-overlapping bits and a non-zero high word.
    let entry = build_dir_entry(
        b"BIG     TXT",
        0x20,
        0,
        0x1234, // first_cluster_high
        0x5678, // first_cluster_low (no overlap with high<<16)
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    assert_eq!(entry.first_cluster(), 0x1234_5678);

    // High = 0 (FAT16 case): only low matters.
    let fat16_style = build_dir_entry(b"SMALL      ", 0x10, 0, 0, 0x1234, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(fat16_style.first_cluster(), 0x0000_1234);

    // Both high and low non-zero — choose values that share bits so
    // `| -> ^` (XOR) would flip the shared bits and break the test.
    let shared = build_dir_entry(b"OVERLAP TXT", 0x20, 0, 0x0001, 0x0001, 0, 0, 0, 0, 0, 0, 0);
    // (1 << 16) | 1 = 0x10001; (1 << 16) ^ 1 = 0x10001 — same. Pick
    // different shared positions.
    assert_eq!(shared.first_cluster(), 0x0001_0001);
    // Anchor the XOR case: high << 16 = 0x10000, low = 0xFFFF.
    // `|` → 0x1FFFF, `^` → 0x1FFFF (same again). Bitwise XOR vs OR
    // only differ when bits overlap. Since high is shifted by 16,
    // the only way to overlap is to have low bits beyond 0xFFFF —
    // impossible (low is u16). So `| -> ^` is actually equivalent.
    // Refactor will make this explicit, but assert the value remains.
    let max_low = build_dir_entry(b"MAXLOW  TXT", 0x20, 0, 0x0001, 0xFFFF, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(max_low.first_cluster(), 0x0001_FFFF);
}

#[test]
fn dir_entry_long_name_string_returns_none_when_buffer_empty() {
    // Catches `long_name_string -> Option<String> with None`, with
    // Some("xyzzy"), with Some(""), and `delete !`: a present LFN
    // must produce the exact UTF-16-decoded string, and an absent
    // LFN must produce None.
    let lfn: [u16; 5] = [0x0048, 0x0065, 0x006C, 0x006C, 0x006F]; // "Hello"
    let mut data = DirFileEntryData::read_from_bytes(&[0u8; DIR_ENTRY_SIZE]).unwrap();
    data.name = *b"HELLO   TXT";
    let with_lfn = FatDirEntry::with_lfn(data, &lfn).expect("memory");
    assert_eq!(
        with_lfn.long_name_string().expect("memory"),
        Some(String::from("Hello"))
    );

    let no_lfn = build_dir_entry(b"NOLFN   TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(no_lfn.long_name_string().expect("memory"), None);
}

#[test]
fn dir_entry_name_prefers_long_over_short() {
    // Catches `name -> String with String::new()` / "xyzzy".into():
    // a non-empty, non-"xyzzy" assertion rules out the constants,
    // and a long-name fixture exercises the LFN branch while a
    // short-name fixture exercises the fallback.
    let lfn: [u16; 8] = [
        0x004D, 0x0079, 0x0046, 0x0069, 0x006C, 0x0065, 0x002E, 0x0074,
    ]; // "MyFile.t"
    let mut data = DirFileEntryData::read_from_bytes(&[0u8; DIR_ENTRY_SIZE]).unwrap();
    data.name = *b"MYFILE  TXT";
    let with_lfn = FatDirEntry::with_lfn(data, &lfn).expect("memory");
    assert_eq!(with_lfn.name().expect("memory"), "MyFile.t");

    // No LFN → falls back to short-name string.
    let no_lfn = build_dir_entry(b"README  TXT", 0x20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(no_lfn.name().expect("memory"), "README.TXT");
}

#[test]
fn dir_entry_time_accessors_round_trip_raw_fields() {
    // Catches the three time-accessor mutants `-> FatTime with
    // Default::default()`: the assertions use a non-default
    // (non-1980-01-01) date plus a non-zero tenths so any default
    // substitution becomes observable.
    // 2023-06-15 14:30:45.120:
    //   year_offset=43, date = (43<<9)|(6<<5)|15 = 0x56CF
    //   time = (14<<11)|(30<<5)|22 = 0x73D6
    //   tenths = 112 (odd second + 12)
    let entry = build_dir_entry(
        b"DATED   TXT",
        0x20,
        0,
        0,
        2,
        100,
        0x56CF, // create_date
        0x73D6, // create_time
        112,    // create_tenths
        0x56CF, // modify_date
        0x73D6, // modify_time
        0x56CF, // access_date
    );

    let ct = entry.creation_time();
    assert_eq!(ct.year(), 2023);
    assert_eq!(ct.month(), 6);
    assert_eq!(ct.day(), 15);
    assert_eq!(ct.hour(), 14);
    assert_eq!(ct.minute(), 30);
    assert_eq!(ct.second(), 45);
    assert_eq!(ct.millisecond(), 120);

    let mt = entry.modification_time();
    assert_eq!(mt.year(), 2023);
    assert_eq!(mt.day(), 15);
    // Modification has no tenths field; it stays at 0 regardless of
    // create_time_tenths so the second remains even-aligned.
    assert_eq!(mt.millisecond(), 0);

    let ad = entry.access_date();
    assert_eq!(ad.year(), 2023);
    assert_eq!(ad.month(), 6);
    assert_eq!(ad.day(), 15);
    // Access has no time component.
    assert_eq!(ad.hour(), 0);
    assert_eq!(ad.minute(), 0);
    assert_eq!(ad.second(), 0);
}
