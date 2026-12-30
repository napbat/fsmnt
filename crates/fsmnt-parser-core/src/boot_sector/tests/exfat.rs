//! `ExFatBootSector`.

use super::*;

#[test]
fn test_exfat_calculations() {
    // Test shift calculations
    assert_eq!(1u32 << 9, 512); // bytes_per_sector_shift = 9
    assert_eq!(1u32 << 12, 4096); // bytes_per_sector_shift = 12
    assert_eq!(1u32 << (9 + 3), 4096); // 512 byte sectors, 8 sectors per cluster
}

fn create_exfat_boot_sector(
    bytes_per_sector_shift: u8,
    sectors_per_cluster_shift: u8,
    volume_flags: u16,
) -> ExFatBootSector {
    ExFatBootSector {
        jump_instruction: [0xEB, 0x76, 0x90],
        filesystem_name: *b"EXFAT   ",
        must_be_zero: [0; 53],
        partition_offset: U64::new(0),
        volume_length: U64::new(1_000_000),
        fat_offset: U32::new(24),
        fat_length: U32::new(1024),
        cluster_heap_offset: U32::new(1048),
        cluster_count: U32::new(100_000),
        root_directory_cluster: U32::new(4),
        volume_serial_number: U32::new(0x1234_5678),
        filesystem_revision: U16::new(0x0100),
        volume_flags: U16::new(volume_flags),
        bytes_per_sector_shift,
        sectors_per_cluster_shift,
        number_of_fats: 1,
        drive_select: 0x80,
        percent_in_use: 50,
        reserved: [0; 7],
        boot_code: [0; 390],
        boot_signature: U16::new(BOOT_SIGNATURE),
    }
}

#[test]
fn test_exfat_bytes_per_sector() {
    // Shift 9 = 512 bytes
    let exfat_512 = create_exfat_boot_sector(9, 0, 0);
    assert_eq!(exfat_512.bytes_per_sector(), 512);

    // Shift 10 = 1024 bytes
    let exfat_1024 = create_exfat_boot_sector(10, 0, 0);
    assert_eq!(exfat_1024.bytes_per_sector(), 1024);

    // Shift 11 = 2048 bytes
    let exfat_2048 = create_exfat_boot_sector(11, 0, 0);
    assert_eq!(exfat_2048.bytes_per_sector(), 2048);

    // Shift 12 = 4096 bytes
    let exfat_4096 = create_exfat_boot_sector(12, 0, 0);
    assert_eq!(exfat_4096.bytes_per_sector(), 4096);
}

#[test]
fn test_exfat_sectors_per_cluster() {
    // Shift 0 = 1 sector per cluster
    let exfat_1 = create_exfat_boot_sector(9, 0, 0);
    assert_eq!(exfat_1.sectors_per_cluster(), 1);

    // Shift 3 = 8 sectors per cluster
    let exfat_8 = create_exfat_boot_sector(9, 3, 0);
    assert_eq!(exfat_8.sectors_per_cluster(), 8);

    // Shift 7 = 128 sectors per cluster
    let exfat_128 = create_exfat_boot_sector(9, 7, 0);
    assert_eq!(exfat_128.sectors_per_cluster(), 128);
}

#[test]
fn test_exfat_cluster_size() {
    // 512 bytes/sector * 1 sector/cluster = 512 bytes
    let exfat_512 = create_exfat_boot_sector(9, 0, 0);
    assert_eq!(exfat_512.cluster_size(), 512);

    // 512 bytes/sector * 8 sectors/cluster = 4096 bytes
    let exfat_4k = create_exfat_boot_sector(9, 3, 0);
    assert_eq!(exfat_4k.cluster_size(), 4096);

    // 4096 bytes/sector * 8 sectors/cluster = 32768 bytes
    let large_sector_exfat = create_exfat_boot_sector(12, 3, 0);
    assert_eq!(large_sector_exfat.cluster_size(), 32768);

    // 4096 bytes/sector * 128 sectors/cluster = 524_288 bytes (max recommended)
    let exfat_max = create_exfat_boot_sector(12, 7, 0);
    assert_eq!(exfat_max.cluster_size(), 524_288);
}

#[test]
fn test_exfat_is_dirty() {
    // Bit 1 clear = not dirty
    let exfat_clean = create_exfat_boot_sector(9, 3, 0x0000);
    assert!(!exfat_clean.is_dirty());

    // Bit 1 set = dirty
    let exfat_dirty = create_exfat_boot_sector(9, 3, 0x0002);
    assert!(exfat_dirty.is_dirty());

    // Other bits shouldn't affect dirty flag
    let exfat_other = create_exfat_boot_sector(9, 3, 0xFFFD);
    assert!(!exfat_other.is_dirty());
}

#[test]
fn test_exfat_has_media_failure() {
    // Bit 2 clear = no media failure
    let exfat_ok = create_exfat_boot_sector(9, 3, 0x0000);
    assert!(!exfat_ok.has_media_failure());

    // Bit 2 set = media failure
    let exfat_failure = create_exfat_boot_sector(9, 3, 0x0004);
    assert!(exfat_failure.has_media_failure());

    // Other bits shouldn't affect media failure flag
    let exfat_other = create_exfat_boot_sector(9, 3, 0xFFFB);
    assert!(!exfat_other.has_media_failure());
}

#[test]
fn test_exfat_active_fat() {
    // Bit 0 clear = first FAT (0)
    let exfat_fat0 = create_exfat_boot_sector(9, 3, 0x0000);
    assert_eq!(exfat_fat0.active_fat(), 0);

    // Bit 0 set = second FAT (1)
    let exfat_fat1 = create_exfat_boot_sector(9, 3, 0x0001);
    assert_eq!(exfat_fat1.active_fat(), 1);

    // Other bits shouldn't affect active FAT
    let exfat_other = create_exfat_boot_sector(9, 3, 0xFFFE);
    assert_eq!(exfat_other.active_fat(), 0);
}

#[test]
fn exfat_is_valid_well_formed_sector() {
    // Pins `-> bool with false` on the function and the boundary shifts
    // 9 and 12 against `!(9..=12).contains(...)`.
    let bs9 = create_exfat_boot_sector(9, 3, 0);
    assert!(bs9.is_valid());
    let bs12 = create_exfat_boot_sector(12, 0, 0);
    assert!(bs12.is_valid());
}

#[test]
fn exfat_is_valid_rejects_each_invariant_violation() {
    // Bad filesystem_name — pins `!= with ==`.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.filesystem_name = *b"EXFATXY!";
    assert!(!bs.is_valid());

    // Non-zero byte in must_be_zero — pins `delete !`
    // and `== with !=`.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.must_be_zero[27] = 0xAB;
    assert!(!bs.is_valid());

    // Bad boot_signature — pins `!= with ==`.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.boot_signature = U16::new(0x1234);
    assert!(!bs.is_valid());

    // bytes_per_sector_shift out of range below — pins `delete !`
    // (would accept invalid shifts).
    let bs = create_exfat_boot_sector(8, 3, 0);
    assert!(!bs.is_valid());

    // bytes_per_sector_shift out of range above.
    let bs = create_exfat_boot_sector(13, 3, 0);
    assert!(!bs.is_valid());
}
