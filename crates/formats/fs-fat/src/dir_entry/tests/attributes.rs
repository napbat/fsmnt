//! The `FatAttributes` flags.

use super::*;

#[test]
fn test_fat_attributes_individual_flags() {
    assert_eq!(FatAttributes::READ_ONLY.bits(), 0x01);
    assert_eq!(FatAttributes::HIDDEN.bits(), 0x02);
    assert_eq!(FatAttributes::SYSTEM.bits(), 0x04);
    assert_eq!(FatAttributes::VOLUME_ID.bits(), 0x08);
    assert_eq!(FatAttributes::DIRECTORY.bits(), 0x10);
    assert_eq!(FatAttributes::ARCHIVE.bits(), 0x20);
}

#[test]
fn test_fat_attributes_lfn_marker() {
    // LFN is a combination of READ_ONLY | HIDDEN | SYSTEM | VOLUME_ID = 0x0F
    assert_eq!(FatAttributes::LFN.bits(), 0x0F);
    assert!(FatAttributes::LFN.contains(FatAttributes::READ_ONLY));
    assert!(FatAttributes::LFN.contains(FatAttributes::HIDDEN));
    assert!(FatAttributes::LFN.contains(FatAttributes::SYSTEM));
    assert!(FatAttributes::LFN.contains(FatAttributes::VOLUME_ID));
}

#[test]
fn test_fat_attributes_combinations() {
    let attrs = FatAttributes::READ_ONLY | FatAttributes::HIDDEN;
    assert_eq!(attrs.bits(), 0x03);
    assert!(attrs.contains(FatAttributes::READ_ONLY));
    assert!(attrs.contains(FatAttributes::HIDDEN));
    assert!(!attrs.contains(FatAttributes::SYSTEM));

    let dir_attrs = FatAttributes::DIRECTORY | FatAttributes::ARCHIVE;
    assert_eq!(dir_attrs.bits(), 0x30);
}

#[test]
fn test_fat_attributes_from_bits() {
    let attrs = FatAttributes::from_bits_truncate(0x21);
    assert!(attrs.contains(FatAttributes::READ_ONLY));
    assert!(attrs.contains(FatAttributes::ARCHIVE));
    assert!(!attrs.contains(FatAttributes::HIDDEN));
}
