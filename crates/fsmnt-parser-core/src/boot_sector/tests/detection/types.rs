//! The detection result and error types.

use super::*;

#[test]
fn ext_variant_exists_and_is_a_filesystem() {
    let variant = DetectedBootSector::Ext;
    assert!(variant.is_filesystem(), "Ext must classify as a filesystem");
    assert!(!variant.is_partition_table());
}

#[test]
fn test_filesystem_type_debug() {
    // Test Debug derivation
    let fat12 = FilesystemType::Fat12;
    let debug_str = format!("{fat12:?}");
    assert_eq!(debug_str, "Fat12");

    let ntfs = FilesystemType::Ntfs;
    let debug_str = format!("{ntfs:?}");
    assert_eq!(debug_str, "Ntfs");
}

#[test]
fn test_filesystem_type_clone() {
    let fat16 = FilesystemType::Fat16;
    let cloned = fat16;
    assert_eq!(fat16, cloned);
}

#[test]
fn test_filesystem_type_partial_eq() {
    assert_eq!(FilesystemType::Fat12, FilesystemType::Fat12);
    assert_ne!(FilesystemType::Fat12, FilesystemType::Fat16);
    assert_ne!(FilesystemType::Ntfs, FilesystemType::ExFat);
    assert_eq!(FilesystemType::Unknown, FilesystemType::Unknown);
}

#[test]
fn test_filesystem_type_copy() {
    let fat32 = FilesystemType::Fat32;
    let copied = fat32; // Copy, not move
    assert_eq!(fat32, copied); // Can still use original
}

#[test]
fn test_parse_error_debug() {
    let err = ParseError::BufferTooSmall;
    let debug_str = format!("{err:?}");
    assert_eq!(debug_str, "BufferTooSmall");

    let err2 = ParseError::InvalidBootSignature;
    let debug_str2 = format!("{err2:?}");
    assert_eq!(debug_str2, "InvalidBootSignature");
}

#[test]
fn test_parse_error_clone() {
    let err = ParseError::InvalidBytesPerSector;
    let cloned = err;
    assert_eq!(err, cloned);
}

#[test]
fn test_parse_error_partial_eq() {
    assert_eq!(ParseError::BufferTooSmall, ParseError::BufferTooSmall);
    assert_ne!(ParseError::BufferTooSmall, ParseError::ParseFailed);
    assert_eq!(ParseError::UnknownFilesystem, ParseError::UnknownFilesystem);
}

#[test]
fn test_parse_error_copy() {
    let err = ParseError::ParseFailed;
    let copied = err; // Copy, not move
    assert_eq!(err, copied); // Can still use original
}

#[test]
fn is_partition_table_true_for_mbr_and_gpt_only() {
    assert!(DetectedBootSector::MbrPartitioned.is_partition_table());
    assert!(DetectedBootSector::GptPartitioned.is_partition_table());
    // Non-partition-table variants must remain false.
    assert!(!DetectedBootSector::Ntfs.is_partition_table());
    assert!(!DetectedBootSector::Fat32.is_partition_table());
    assert!(!DetectedBootSector::ExFat.is_partition_table());
    assert!(!DetectedBootSector::Ext.is_partition_table());
    assert!(!DetectedBootSector::Apfs.is_partition_table());
    assert!(!DetectedBootSector::Btrfs.is_partition_table());
    assert!(!DetectedBootSector::BitLocker.is_partition_table());
    assert!(!DetectedBootSector::Unknown.is_partition_table());
}
