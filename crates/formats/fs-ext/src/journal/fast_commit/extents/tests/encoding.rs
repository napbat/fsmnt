//! Extent record decoding and length encoding.

use super::*;

#[test]
fn decodes_initialized_extent() {
    let raw = [
        0x34, 0x12, 0x00, 0x00, // ee_block
        0x08, 0x00, // ee_len
        0x00, 0x00, // ee_start_hi
        0x78, 0x56, 0x34, 0x12, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_block, 0x1234);
    assert_eq!(extent.ee_len, 8);
    assert_eq!(extent.ee_pblk, 0x1234_5678);
    assert!(!extent.unwritten);
}

#[test]
fn decodes_unwritten_extent_len_without_high_bit() {
    let raw = [
        0x01, 0x00, 0x00, 0x00, // ee_block
        0x05, 0x80, // ee_len with unwritten bit
        0x00, 0x00, // ee_start_hi
        0x02, 0x00, 0x00, 0x00, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_block, 1);
    assert_eq!(extent.ee_len, 5);
    assert_eq!(extent.ee_pblk, 2);
    assert!(extent.unwritten);
}

#[test]
fn decodes_initialized_max_len_boundary() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, // ee_block
        0x00, 0x80, // initialized max len, not unwritten
        0x00, 0x00, // ee_start_hi
        0x03, 0x00, 0x00, 0x00, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_len, 32768);
    assert!(!extent.unwritten);
}

#[test]
fn composes_48_bit_physical_block() {
    let raw = [
        0x00, 0x00, 0x00, 0x00, // ee_block
        0x01, 0x00, // ee_len
        0x34, 0x12, // ee_start_hi
        0x78, 0x56, 0x34, 0x12, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_pblk, 0x1234_1234_5678);
}

#[test]
fn extent_len_encoding_boundaries_match_ext4_encoding() {
    assert_eq!(
        super::encode_extent_len(32768, false, TEST_INUM).expect("initialized max"),
        32768
    );
    assert_eq!(
        super::encode_extent_len(32767, true, TEST_INUM).expect("unwritten max"),
        65535
    );
    assert!(matches!(
        super::encode_extent_len(32768, true, TEST_INUM),
        Err(ExtError::InvalidExtentHeader { inode: TEST_INUM })
    ));
}
