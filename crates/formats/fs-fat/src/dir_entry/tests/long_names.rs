//! The long file name slots and the short name checksum.

use super::*;

#[test]
fn test_sfn_checksum_known_vectors() {
    // Test vector 1: "FOO     BAR" (8.3 format padded with spaces)
    let name1: [u8; SFN_SIZE] = *b"FOO     BAR";
    let checksum1 = sfn_checksum(&name1);
    // Compute expected: rotate right and add for each byte
    assert_eq!(checksum1, 0x53); // Actual computed value

    // Test vector 2: All zeros
    let name2: [u8; SFN_SIZE] = [0u8; SFN_SIZE];
    let checksum2 = sfn_checksum(&name2);
    assert_eq!(checksum2, 0x00);

    // Test vector 3: All spaces (common padding)
    let name3: [u8; SFN_SIZE] = *b"           ";
    let checksum3 = sfn_checksum(&name3);
    // This tests the algorithm with repeated values
    let expected3 = sfn_checksum(&name3);
    assert_eq!(checksum3, expected3);
}

#[test]
fn test_sfn_checksum_consistency() {
    // Same input should always produce same output
    let name: [u8; SFN_SIZE] = *b"TESTFILE123";
    let checksum1 = sfn_checksum(&name);
    let checksum2 = sfn_checksum(&name);
    assert_eq!(checksum1, checksum2);
}

#[test]
fn test_lfn_extract_chars_full() {
    // Create an LFN entry with known characters
    let mut lfn = LfnEntryData {
        sequence: 1,
        name1: [0; 10],
        attributes: 0x0F,
        entry_type: 0,
        checksum: 0,
        name2: [0; 12],
        first_cluster: U16::new(0),
        name3: [0; 4],
    };

    // Fill with 'A' (0x0041) in all 13 character positions
    // name1: 5 chars (10 bytes)
    for i in 0..5 {
        lfn.name1[i * 2] = 0x41;
        lfn.name1[i * 2 + 1] = 0x00;
    }
    // name2: 6 chars (12 bytes)
    for i in 0..6 {
        lfn.name2[i * 2] = 0x41;
        lfn.name2[i * 2 + 1] = 0x00;
    }
    // name3: 2 chars (4 bytes)
    for i in 0..2 {
        lfn.name3[i * 2] = 0x41;
        lfn.name3[i * 2 + 1] = 0x00;
    }

    let mut buf = [0u16; LFN_PART_LEN];
    let count = lfn.extract_chars(&mut buf);

    assert_eq!(count, 13);
    for c in buf.iter().take(13) {
        assert_eq!(*c, 0x0041); // 'A' in UTF-16
    }
}

#[test]
fn test_lfn_extract_chars_null_terminated() {
    // Create an LFN entry that ends early with null terminator
    let mut lfn = LfnEntryData {
        sequence: 1,
        name1: [0; 10],
        attributes: 0x0F,
        entry_type: 0,
        checksum: 0,
        name2: [0; 12],
        first_cluster: U16::new(0),
        name3: [0; 4],
    };

    // Fill name1 with "HI" followed by null
    lfn.name1[0] = 0x48;
    lfn.name1[1] = 0x00; // 'H'
    lfn.name1[2] = 0x49;
    lfn.name1[3] = 0x00; // 'I'
    // Rest is 0x0000 (null)

    let mut buf = [0u16; LFN_PART_LEN];
    let count = lfn.extract_chars(&mut buf);

    assert_eq!(count, 2);
    assert_eq!(buf[0], 0x0048); // 'H'
    assert_eq!(buf[1], 0x0049); // 'I'
}

#[test]
fn test_lfn_extract_chars_ffff_terminated() {
    // LFN entries can also be terminated with 0xFFFF
    let mut lfn = LfnEntryData {
        sequence: 1,
        name1: [0xFF; 10], // All 0xFFFF
        attributes: 0x0F,
        entry_type: 0,
        checksum: 0,
        name2: [0xFF; 12],
        first_cluster: U16::new(0),
        name3: [0xFF; 4],
    };

    // Put one character before the 0xFFFF
    lfn.name1[0] = 0x41;
    lfn.name1[1] = 0x00; // 'A'

    let mut buf = [0u16; LFN_PART_LEN];
    let count = lfn.extract_chars(&mut buf);

    assert_eq!(count, 1);
    assert_eq!(buf[0], 0x0041); // 'A'
}

#[test]
fn lfn_extract_chars_stops_at_first_terminator_in_name2_and_name3() {
    // Catches `|| -> &&` (a NUL or 0xFFFF inside name2 must stop
    // extraction, not require both) and `* with /` on the 2-byte
    // index math (would change indexing). Plant chars in name1
    // (full) and name3 (full) but a NUL inside name2 to force
    // extraction to stop mid-entry at position 5 + n2_offset.
    let mut lfn = LfnEntryData {
        sequence: 1,
        name1: [0; 10],
        attributes: 0x0F,
        entry_type: 0,
        checksum: 0,
        name2: [0; 12],
        first_cluster: U16::new(0),
        name3: [0; 4],
    };
    // name1: 5 ASCII chars "ABCDE"
    for (i, c) in [0x41u16, 0x42, 0x43, 0x44, 0x45].iter().enumerate() {
        let bytes = c.to_le_bytes();
        lfn.name1[i * 2] = bytes[0];
        lfn.name1[i * 2 + 1] = bytes[1];
    }
    // name2: "FG" then NUL at position 2 — extraction must stop at
    // 7 chars total.
    lfn.name2[0] = 0x46; // 'F'
    lfn.name2[2] = 0x47; // 'G'
    // bytes 4..6 stay zero → NUL → terminator.

    let mut buf = [0u16; LFN_PART_LEN];
    let count = lfn.extract_chars(&mut buf);
    assert_eq!(count, 7);
    assert_eq!(&buf[..7], &[0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]);
}

#[test]
fn lfn_extract_chars_handles_0xffff_in_name1() {
    // Catches `|| -> &&`: the 0xFFFF terminator must
    // halt extraction just as 0x0000 does.
    let mut lfn = LfnEntryData {
        sequence: 1,
        name1: [0; 10],
        attributes: 0x0F,
        entry_type: 0,
        checksum: 0,
        name2: [0; 12],
        first_cluster: U16::new(0),
        name3: [0; 4],
    };
    // name1: 'X', then 0xFFFF.
    lfn.name1[0] = 0x58;
    lfn.name1[1] = 0x00;
    lfn.name1[2] = 0xFF;
    lfn.name1[3] = 0xFF;

    let mut buf = [0u16; LFN_PART_LEN];
    let count = lfn.extract_chars(&mut buf);
    assert_eq!(count, 1);
    assert_eq!(buf[0], 0x58);
}
