//! The FAT extended BPBs and the FAT32 `FSInfo` sector.

mod kind;

use super::*;

fn create_fat16_ebpb(boot_sig: u8, volume_label: &[u8; 11], fs_type: [u8; 8]) -> Fat16Ebpb {
    Fat16Ebpb {
        drive_number: 0x80,
        reserved1: 0,
        boot_signature: boot_sig,
        volume_serial_number: U32::new(0x1234_5678),
        volume_label: *volume_label,
        filesystem_type: fs_type,
    }
}

#[test]
fn test_fat16_ebpb_has_extended_fields() {
    // 0x29 means all extended fields are valid
    let ebpb_29 = create_fat16_ebpb(0x29, b"NO NAME    ", *b"FAT16   ");
    assert!(ebpb_29.has_extended_fields());

    // 0x28 means only serial number is valid
    let ebpb_28 = create_fat16_ebpb(0x28, b"NO NAME    ", *b"FAT16   ");
    assert!(ebpb_28.has_extended_fields());

    // Other values mean no extended fields
    let ebpb_other = create_fat16_ebpb(0x00, b"NO NAME    ", *b"FAT16   ");
    assert!(!ebpb_other.has_extended_fields());

    let ebpb_27 = create_fat16_ebpb(0x27, b"NO NAME    ", *b"FAT16   ");
    assert!(!ebpb_27.has_extended_fields());
}

#[test]
fn test_fat16_ebpb_volume_label_str() {
    let ebpb = create_fat16_ebpb(0x29, b"MY VOLUME  ", *b"FAT16   ");
    assert_eq!(ebpb.volume_label_str(), "MY VOLUME");

    let ebpb_no_label = create_fat16_ebpb(0x29, b"NO NAME    ", *b"FAT16   ");
    assert_eq!(ebpb_no_label.volume_label_str(), "NO NAME");

    // Test with null bytes
    let ebpb_null = create_fat16_ebpb(0x29, b"LABEL\0\0\0\0\0\0", *b"FAT16   ");
    assert_eq!(ebpb_null.volume_label_str(), "LABEL");
}

#[test]
fn test_fat16_ebpb_filesystem_type_str() {
    let ebpb_fat12 = create_fat16_ebpb(0x29, b"NO NAME    ", *b"FAT12   ");
    assert_eq!(ebpb_fat12.filesystem_type_str(), "FAT12");

    let ebpb_fat16 = create_fat16_ebpb(0x29, b"NO NAME    ", *b"FAT16   ");
    assert_eq!(ebpb_fat16.filesystem_type_str(), "FAT16");

    let ebpb_fat = create_fat16_ebpb(0x29, b"NO NAME    ", *b"FAT     ");
    assert_eq!(ebpb_fat.filesystem_type_str(), "FAT");
}

fn create_fat32_ebpb(ext_flags: u16, volume_label: &[u8; 11]) -> Fat32Ebpb {
    Fat32Ebpb {
        sectors_per_fat_32: U32::new(4096),
        ext_flags: U16::new(ext_flags),
        fs_version: U16::new(0),
        root_cluster: U32::new(2),
        fs_info_sector: U16::new(1),
        backup_boot_sector: U16::new(6),
        reserved: [0; 12],
        drive_number: 0x80,
        reserved1: 0,
        boot_signature: 0x29,
        volume_serial_number: U32::new(0x1234_5678),
        volume_label: *volume_label,
        filesystem_type: *b"FAT32   ",
    }
}

#[test]
fn test_fat32_ebpb_fat_mirroring_enabled() {
    // Bit 7 clear = mirroring enabled
    let ebpb_mirrored = create_fat32_ebpb(0x0000, b"NO NAME    ");
    assert!(ebpb_mirrored.fat_mirroring_enabled());

    // Bit 7 set = mirroring disabled
    let ebpb_not_mirrored = create_fat32_ebpb(0x0080, b"NO NAME    ");
    assert!(!ebpb_not_mirrored.fat_mirroring_enabled());

    // Other bits shouldn't affect this
    let ebpb_other_bits = create_fat32_ebpb(0x000F, b"NO NAME    ");
    assert!(ebpb_other_bits.fat_mirroring_enabled());
}

#[test]
fn test_fat32_ebpb_active_fat() {
    // Active FAT is in bits 0-3
    let ebpb_fat0 = create_fat32_ebpb(0x0080, b"NO NAME    ");
    assert_eq!(ebpb_fat0.active_fat(), 0);

    let ebpb_fat1 = create_fat32_ebpb(0x0081, b"NO NAME    ");
    assert_eq!(ebpb_fat1.active_fat(), 1);

    let ebpb_fat15 = create_fat32_ebpb(0x008F, b"NO NAME    ");
    assert_eq!(ebpb_fat15.active_fat(), 15);

    // Upper bits shouldn't affect result
    let ebpb_upper_bits = create_fat32_ebpb(0xFF03, b"NO NAME    ");
    assert_eq!(ebpb_upper_bits.active_fat(), 3);
}

#[test]
fn test_fat32_ebpb_volume_label_str() {
    let ebpb = create_fat32_ebpb(0x0000, b"MY DRIVE   ");
    assert_eq!(ebpb.volume_label_str(), "MY DRIVE");

    let ebpb_null = create_fat32_ebpb(0x0000, b"TEST\0\0\0\0\0\0\0");
    assert_eq!(ebpb_null.volume_label_str(), "TEST");
}

fn create_fat32_fsinfo(
    lead_sig: u32,
    struct_sig: u32,
    trail_sig: u32,
    free_count: u32,
    next_free: u32,
) -> Fat32FsInfo {
    Fat32FsInfo {
        lead_signature: U32::new(lead_sig),
        reserved1: [0; 480],
        struct_signature: U32::new(struct_sig),
        free_cluster_count: U32::new(free_count),
        next_free_cluster: U32::new(next_free),
        reserved2: [0; 12],
        trail_signature: U32::new(trail_sig),
    }
}

#[test]
fn test_fat32_fsinfo_is_valid() {
    // All signatures correct
    let valid = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        100,
    );
    assert!(valid.is_valid());

    // Invalid lead signature
    let invalid_lead = create_fat32_fsinfo(
        0x0000_0000,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        100,
    );
    assert!(!invalid_lead.is_valid());

    // Invalid struct signature
    let invalid_struct = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        0x0000_0000,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        100,
    );
    assert!(!invalid_struct.is_valid());

    // Invalid trail signature
    let invalid_trail = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        0x0000_0000,
        1000,
        100,
    );
    assert!(!invalid_trail.is_valid());
}

#[test]
fn test_fat32_fsinfo_free_clusters() {
    // Known value
    let fsinfo_known = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        50000,
        100,
    );
    assert_eq!(fsinfo_known.free_clusters(), Some(50000));

    // Unknown (0xFFFF_FFFF)
    let fsinfo_unknown = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        0xFFFF_FFFF,
        100,
    );
    assert_eq!(fsinfo_unknown.free_clusters(), None);

    // Zero is valid
    let fsinfo_zero = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        0,
        100,
    );
    assert_eq!(fsinfo_zero.free_clusters(), Some(0));
}

#[test]
fn test_fat32_fsinfo_next_free() {
    // Valid hint (>= 2)
    let fsinfo_valid = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        100,
    );
    assert_eq!(fsinfo_valid.next_free(), Some(100));

    // Cluster 2 is valid (first data cluster)
    let fsinfo_cluster2 = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        2,
    );
    assert_eq!(fsinfo_cluster2.next_free(), Some(2));

    // Unknown (0xFFFF_FFFF)
    let fsinfo_unknown = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        0xFFFF_FFFF,
    );
    assert_eq!(fsinfo_unknown.next_free(), None);

    // Invalid (< 2)
    let fsinfo_zero = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        0,
    );
    assert_eq!(fsinfo_zero.next_free(), None);

    let fsinfo_one = create_fat32_fsinfo(
        Fat32FsInfo::LEAD_SIGNATURE,
        Fat32FsInfo::STRUCT_SIGNATURE,
        Fat32FsInfo::TRAIL_SIGNATURE,
        1000,
        1,
    );
    assert_eq!(fsinfo_one.next_free(), None);
}
