use super::ext::*;
use super::*;
use core::mem::size_of;

#[test]
fn test_structure_sizes() {
    assert_eq!(size_of::<BootSectorHeader>(), 11);
    assert_eq!(size_of::<DosBpb>(), 25);
    assert_eq!(size_of::<Fat16Ebpb>(), 26);
    assert_eq!(size_of::<Fat32Ebpb>(), 54);
    assert_eq!(size_of::<NtfsEbpb>(), 48);
    assert_eq!(size_of::<ExFatBootSector>(), 512);
    assert_eq!(size_of::<Fat32FsInfo>(), 512);

    // Verify complete boot sector layouts
    assert_eq!(size_of::<Fat16BootSector>(), 512);
    assert_eq!(size_of::<Fat32BootSector>(), 512);
    assert_eq!(size_of::<NtfsBootSector>(), 512);
}

#[test]
fn test_ntfs_cluster_size_decode() {
    let cluster_size = 4096u32;

    // Positive value: multiply by cluster size
    assert_eq!(NtfsEbpb::decode_cluster_size_field(1, cluster_size), 4096);
    assert_eq!(NtfsEbpb::decode_cluster_size_field(2, cluster_size), 8192);

    // Negative value: 2^(-value) bytes
    // -10 (0xF6 as i8) = 2^10 = 1024
    assert_eq!(NtfsEbpb::decode_cluster_size_field(-10, cluster_size), 1024);
    // -12 (0xF4 as i8) = 2^12 = 4096
    assert_eq!(NtfsEbpb::decode_cluster_size_field(-12, cluster_size), 4096);
}

#[test]
fn test_exfat_calculations() {
    // Test shift calculations
    assert_eq!(1u32 << 9, 512); // bytes_per_sector_shift = 9
    assert_eq!(1u32 << 12, 4096); // bytes_per_sector_shift = 12
    assert_eq!(1u32 << (9 + 3), 4096); // 512 byte sectors, 8 sectors per cluster
}

fn create_header(oem_id: [u8; 8]) -> BootSectorHeader {
    BootSectorHeader {
        jump_instruction: [0xEB, 0x76, 0x90],
        oem_id,
    }
}

#[test]
fn test_boot_sector_header_is_ntfs() {
    let ntfs_header = create_header(*b"NTFS    ");
    assert!(ntfs_header.is_ntfs());
    assert!(!ntfs_header.is_exfat());

    let fat_header = create_header(*b"MSDOS5.0");
    assert!(!fat_header.is_ntfs());

    let other_header = create_header(*b"NTFS    "); // trailing different (for completeness)
    assert!(other_header.is_ntfs());

    let almost_ntfs = create_header(*b"NTFS   \0");
    assert!(!almost_ntfs.is_ntfs()); // must be exactly "NTFS    "
}

#[test]
fn test_boot_sector_header_is_exfat() {
    let exfat_header = create_header(*b"EXFAT   ");
    assert!(exfat_header.is_exfat());
    assert!(!exfat_header.is_ntfs());

    let fat_header = create_header(*b"MSDOS5.0");
    assert!(!fat_header.is_exfat());

    let almost_exfat = create_header(*b"EXFAT  \0");
    assert!(!almost_exfat.is_exfat()); // must be exactly "EXFAT   "
}

#[test]
fn test_boot_sector_header_oem_id_str() {
    let ntfs_header = create_header(*b"NTFS    ");
    assert_eq!(ntfs_header.oem_id_str(), "NTFS");

    let fat_header = create_header(*b"MSDOS5.0");
    assert_eq!(fat_header.oem_id_str(), "MSDOS5.0");

    let mkdosfs_header = create_header(*b"mkdosfs ");
    assert_eq!(mkdosfs_header.oem_id_str(), "mkdosfs");

    // Test with null bytes
    let null_header = create_header(*b"TEST\0\0\0\0");
    assert_eq!(null_header.oem_id_str(), "TEST");

    // Test with mixed spaces and nulls - trim_end removes consecutive trailing space/null
    let mixed_header = create_header(*b"ABC \0 \0\0");
    assert_eq!(mixed_header.oem_id_str(), "ABC"); // all trailing space/null trimmed
}

#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors DosBpb fields"
)]
fn create_dos_bpb(
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    reserved_sectors: u16,
    num_fats: u8,
    root_entry_count: u16,
    total_sectors_16: u16,
    sectors_per_fat_16: u16,
    total_sectors_32: u32,
) -> DosBpb {
    DosBpb {
        bytes_per_sector: U16::new(bytes_per_sector),
        sectors_per_cluster,
        reserved_sectors: U16::new(reserved_sectors),
        num_fats,
        root_entry_count: U16::new(root_entry_count),
        total_sectors_16: U16::new(total_sectors_16),
        media_descriptor: 0xF8,
        sectors_per_fat_16: U16::new(sectors_per_fat_16),
        sectors_per_track: U16::new(63),
        num_heads: U16::new(255),
        hidden_sectors: U32::new(0),
        total_sectors_32: U32::new(total_sectors_32),
    }
}

#[test]
fn test_dos_bpb_total_sectors_16bit() {
    // When total_sectors_16 is non-zero, use it
    let bpb = create_dos_bpb(512, 1, 1, 2, 512, 2880, 9, 0);
    assert_eq!(bpb.total_sectors(), 2880);
}

#[test]
fn ext_variant_exists_and_is_a_filesystem() {
    let variant = DetectedBootSector::Ext;
    assert!(variant.is_filesystem(), "Ext must classify as a filesystem");
    assert!(!variant.is_partition_table());
}

#[test]
fn test_dos_bpb_total_sectors_32bit() {
    // When total_sectors_16 is 0, use total_sectors_32
    let bpb = create_dos_bpb(512, 8, 32, 2, 0, 0, 0, 4_194_304);
    assert_eq!(bpb.total_sectors(), 4_194_304);
}

#[test]
fn test_dos_bpb_cluster_size() {
    // 512 bytes/sector * 1 sector/cluster = 512 bytes/cluster
    let bpb1 = create_dos_bpb(512, 1, 1, 2, 512, 2880, 9, 0);
    assert_eq!(bpb1.cluster_size(), 512);

    // 512 bytes/sector * 8 sectors/cluster = 4096 bytes/cluster
    let bpb2 = create_dos_bpb(512, 8, 32, 2, 0, 0, 0, 4_194_304);
    assert_eq!(bpb2.cluster_size(), 4096);

    // 4096 bytes/sector * 1 sector/cluster = 4096 bytes/cluster
    let bpb3 = create_dos_bpb(4096, 1, 1, 2, 0, 0, 0, 1_000_000);
    assert_eq!(bpb3.cluster_size(), 4096);

    // 4096 bytes/sector * 128 sectors/cluster = 524_288 bytes/cluster
    let bpb4 = create_dos_bpb(4096, 128, 32, 2, 0, 0, 0, 10_000_000);
    assert_eq!(bpb4.cluster_size(), 524_288);
}

#[test]
fn test_dos_bpb_looks_like_ntfs() {
    // NTFS: reserved_sectors=0, num_fats=0, root_entry_count=0, sectors_per_fat_16=0
    let ntfs_bpb = create_dos_bpb(512, 8, 0, 0, 0, 0, 0, 0);
    assert!(ntfs_bpb.looks_like_ntfs());

    // FAT16: has reserved sectors and FATs
    let fat16_bpb = create_dos_bpb(512, 4, 1, 2, 512, 32000, 128, 0);
    assert!(!fat16_bpb.looks_like_ntfs());

    // FAT32: has reserved sectors and FATs (even though sectors_per_fat_16=0)
    let fat32_bpb = create_dos_bpb(512, 8, 32, 2, 0, 0, 0, 4_194_304);
    assert!(!fat32_bpb.looks_like_ntfs()); // has reserved_sectors and num_fats
}

#[test]
fn test_dos_bpb_looks_like_exfat() {
    // exFAT: bytes_per_sector=0 (uses shift instead)
    let exfat_bpb = create_dos_bpb(0, 0, 0, 0, 0, 0, 0, 0);
    assert!(exfat_bpb.looks_like_exfat());

    // FAT: has bytes_per_sector
    let fat_bpb = create_dos_bpb(512, 4, 1, 2, 512, 32000, 128, 0);
    assert!(!fat_bpb.looks_like_exfat());
}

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
fn test_ntfs_ebpb_mft_record_size() {
    let mut ebpb_data = [0u8; 48];
    // clusters_per_mft_record at offset 0x40 - 0x24 = 0x1C (28)
    ebpb_data[28] = 0xF6u8; // -10 as i8 = 1024 bytes

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.mft_record_size(4096), 1024);
}

#[test]
fn test_ntfs_ebpb_index_buffer_size() {
    let mut ebpb_data = [0u8; 48];
    // clusters_per_index_buffer at offset 0x44 - 0x24 = 0x20 (32)
    ebpb_data[32] = 0xF4u8; // -12 as i8 = 4096 bytes

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.index_buffer_size(4096), 4096);
}

#[test]
fn test_ntfs_ebpb_positive_cluster_values() {
    let mut ebpb_data = [0u8; 48];
    // Test with positive cluster counts
    ebpb_data[28] = 2; // 2 clusters per MFT record
    ebpb_data[32] = 4; // 4 clusters per index buffer

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.mft_record_size(4096), 8192); // 2 * 4096
    assert_eq!(ebpb.index_buffer_size(4096), 16384); // 4 * 4096
}

#[test]
fn test_parse_boot_sector_buffer_too_small() {
    let small_buffer = [0u8; 100];
    let result = parse_boot_sector(&small_buffer);
    assert_eq!(result.unwrap_err(), ParseError::BufferTooSmall);
}

#[test]
fn test_parse_boot_sector_invalid_signature() {
    let mut buffer = [0u8; 512];
    // No boot signature (0xAA55)
    let result = parse_boot_sector(&buffer);
    assert_eq!(result.unwrap_err(), ParseError::InvalidBootSignature);

    // Wrong signature
    buffer[510] = 0x00;
    buffer[511] = 0x00;
    let result2 = parse_boot_sector(&buffer);
    assert_eq!(result2.unwrap_err(), ParseError::InvalidBootSignature);
}

#[test]
fn test_boot_sector_header_is_bitlocker() {
    let bl_header = create_header(*b"-FVE-FS-");
    assert!(bl_header.is_bitlocker());
    assert!(!bl_header.is_ntfs());
    assert!(!bl_header.is_exfat());

    let ntfs_header = create_header(*b"NTFS    ");
    assert!(!ntfs_header.is_bitlocker());

    let fat_header = create_header(*b"MSDOS5.0");
    assert!(!fat_header.is_bitlocker());

    let almost_bl = create_header(*b"-FVE-FS\0");
    assert!(!almost_bl.is_bitlocker());
}

#[test]
fn test_parse_boot_sector_bitlocker() {
    let mut buffer = [0u8; 512];

    // Boot signature
    buffer[510] = 0x55;
    buffer[511] = 0xAA;

    // OEM ID: "-FVE-FS-"
    buffer[3..11].copy_from_slice(b"-FVE-FS-");

    // BPB: valid NTFS-like layout (512 bytes/sector, 8 sectors/cluster)
    buffer[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x0D] = 8;

    // NTFS-style EBPB fields reused by BitLocker:
    // total_sectors at offset 0x28
    buffer[0x28..0x30].copy_from_slice(&1_048_576_u64.to_le_bytes());
    // volume_serial_number at offset 0x48
    buffer[0x48..0x50].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());

    let parsed = parse_boot_sector(&buffer).expect("should parse as BitLocker");
    match parsed {
        ParsedBootSector::BitLocker {
            header,
            bpb,
            total_sectors,
            volume_serial_number,
            boot_code,
        } => {
            assert!(header.is_bitlocker());
            assert_eq!(bpb.bytes_per_sector.get(), 512);
            assert_eq!(bpb.sectors_per_cluster, 8);
            assert_eq!(total_sectors, 1_048_576);
            assert_eq!(volume_serial_number, 0xDEAD_BEEF_CAFE_BABE);
            assert_eq!(boot_code.len(), 510 - 0x54);
        }
        other => panic!("Expected BitLocker, got {other:?}"),
    }
}

#[test]
fn test_detected_boot_sector_bitlocker() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"-FVE-FS-");
    buffer[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x0D] = 8;
    buffer[0x28..0x30].copy_from_slice(&1_048_576_u64.to_le_bytes());

    let detected = DetectedBootSector::from_bytes(&buffer);
    assert_eq!(detected, DetectedBootSector::BitLocker);
    assert!(!detected.is_filesystem());
    assert!(!detected.is_partition_table());
}

#[test]
fn test_bitlocker_wins_over_ntfs_like_bpb() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"-FVE-FS-");
    buffer[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x0D] = 8;
    buffer[0x28..0x30].copy_from_slice(&2_097_152_u64.to_le_bytes());

    let parsed = parse_boot_sector(&buffer).expect("should parse");
    let ParsedBootSector::BitLocker { .. } = parsed else {
        panic!("Expected BitLocker, got {parsed:?}");
    };
}

#[test]
fn test_malformed_bitlocker_falls_through_to_partition_table() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"-FVE-FS-");
    // bytes_per_sector left at 0 — invalid BPB, so filesystem parse fails
    // and falls through to partition table detection

    let result = parse_boot_sector(&buffer);
    assert_eq!(result.unwrap_err(), ParseError::UnknownFilesystem);
}

#[test]
fn test_diagnose_boot_sector_buffer_too_small() {
    let diagnosis = diagnose_boot_sector(&[0u8; 128]);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::BufferTooSmall)
    );
}

#[test]
fn test_diagnose_boot_sector_all_zeroes() {
    let diagnosis = diagnose_boot_sector(&[0u8; 512]);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::AllZeroes)
    );
}

#[test]
fn test_diagnose_boot_sector_invalid_signature() {
    let mut buffer = [0u8; 512];
    buffer[3..11].copy_from_slice(b"NTFS    ");
    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::InvalidBootSignature)
    );
}

#[test]
fn test_diagnose_boot_sector_unknown_with_hints() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"NTFS    ");
    // invalid bytes per sector keeps this from parsing as NTFS
    buffer[0x0B..0x0D].copy_from_slice(&123u16.to_le_bytes());

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnknownFilesystem {
            ntfs_oem_hint: true,
            exfat_hint: false,
            bitlocker_hint: false,
            mbr_layout_hint: true,
        })
    );
}

#[test]
fn test_diagnose_boot_sector_unsupported_hpfs() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"HPFS    ");
    buffer[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x0D] = 1;
    buffer[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes());
    buffer[0x10] = 2;
    buffer[0x11..0x13].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x13..0x15].copy_from_slice(&0u16.to_le_bytes());
    buffer[0x15] = 0xF8;
    buffer[0x16..0x18].copy_from_slice(&9u16.to_le_bytes());
    buffer[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnsupportedFilesystem(
            FilesystemType::Hpfs
        ))
    );
}

fn synthesize_ext_superblock(buf: &mut [u8]) {
    // s_magic at offset 1024 + 0x38 = 0x438 (little-endian 0xEF53)
    buf[0x438] = 0x53;
    buf[0x439] = 0xEF;
    // s_log_block_size at offset 1024 + 0x18: set to 2 (4 KiB blocks)
    buf[1024 + 0x18..1024 + 0x18 + 4].copy_from_slice(&2u32.to_le_bytes());
    // s_blocks_per_group at offset 1024 + 0x20: non-zero
    buf[1024 + 0x20..1024 + 0x20 + 4].copy_from_slice(&32_768u32.to_le_bytes());
    // s_inodes_per_group at offset 1024 + 0x28: non-zero
    buf[1024 + 0x28..1024 + 0x28 + 4].copy_from_slice(&8_192u32.to_le_bytes());
}

#[test]
fn from_bytes_detects_ext_with_valid_sanity_fields() {
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_ext_superblock(&mut buf);
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Ext
    );
}

fn synthesize_apfs_superblock(buf: &mut [u8]) {
    // obj_phys_t object type at 0x18: OBJECT_TYPE_NX_SUPERBLOCK (0x01).
    buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes());
    // nx_magic at 0x20: "NXSB".
    buf[0x20..0x24].copy_from_slice(b"NXSB");
    // nx_block_size at 0x24: 4 KiB.
    buf[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
}

fn synthesize_btrfs_superblock(buf: &mut [u8]) {
    let base = 0x1_0000;
    buf[base + 0x30..base + 0x38].copy_from_slice(&0x1_0000u64.to_le_bytes());
    buf[base + 0x40..base + 0x48].copy_from_slice(b"_BHRfS_M");
    buf[base + 0x48..base + 0x50].copy_from_slice(&42u64.to_le_bytes());
    buf[base + 0x70..base + 0x78].copy_from_slice(&1_073_741_824u64.to_le_bytes());
    buf[base + 0x78..base + 0x80].copy_from_slice(&16_777_216u64.to_le_bytes());
    buf[base + 0x88..base + 0x90].copy_from_slice(&1u64.to_le_bytes());
    buf[base + 0x90..base + 0x94].copy_from_slice(&4096u32.to_le_bytes());
    buf[base + 0x94..base + 0x98].copy_from_slice(&16_384u32.to_le_bytes());
}

fn btrfs_volume_probe() -> Vec<u8> {
    let offset = usize::try_from(BTRFS_PRIMARY_SUPERBLOCK_OFFSET).expect("offset fits usize");
    vec![0_u8; offset + BTRFS_SUPERBLOCK_PROBE_SIZE]
}

#[test]
fn from_bytes_detects_apfs_container() {
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_apfs_superblock(&mut buf);
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Apfs
    );
    assert!(DetectedBootSector::Apfs.is_filesystem());
}

#[test]
fn from_bytes_rejects_apfs_with_bad_block_size() {
    // A non-power-of-two nx_block_size must not be classified as APFS.
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_apfs_superblock(&mut buf);
    buf[0x24..0x28].copy_from_slice(&5000u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_detects_btrfs_primary_superblock() {
    let mut buf = btrfs_volume_probe();
    synthesize_btrfs_superblock(&mut buf);

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Btrfs
    );
    assert!(DetectedBootSector::Btrfs.is_filesystem());
}

#[test]
fn from_bytes_rejects_btrfs_magic_without_primary_address() {
    let mut buf = btrfs_volume_probe();
    synthesize_btrfs_superblock(&mut buf);
    buf[0x1_0030..0x1_0038].fill(0);

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_rejects_btrfs_with_invalid_node_geometry() {
    let mut buf = btrfs_volume_probe();
    synthesize_btrfs_superblock(&mut buf);
    buf[0x1_0094..0x1_0098].copy_from_slice(&8192u32.to_le_bytes());
    buf[0x1_0090..0x1_0094].copy_from_slice(&16_384u32.to_le_bytes());

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_requires_btrfs_geometry_region() {
    let mut buf = vec![0u8; 0x1_0097];
    let base = 0x1_0000;
    buf[base + 0x40..base + 0x48].copy_from_slice(b"_BHRfS_M");

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_short_buffer_does_not_detect_ext() {
    // Buffer below EXT_PROBE_MIN_LEN must fall through to the existing
    // 512-byte signature checks and return Unknown for unrecognized
    // bytes. A real ext image's first 512 bytes don't carry the ext
    // magic.
    let buf = vec![0u8; 512];
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_ext_detection_requires_full_magic_region() {
    // Buffer one byte short of 0x43A must not claim Ext.
    let buf = vec![0u8; EXT_PROBE_MIN_LEN - 1];
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn from_bytes_prefers_gpt_over_coincidental_ext_magic_in_partition_array() {
    // Construct 2048 bytes of "GPT disk with stray 0xEF53 at 0x438":
    //   bytes 0..512:   protective MBR with type 0xEE + 0xAA55 signature
    //   bytes 512..:    ignored GPT-header region
    //   bytes 1024..:   plant 0xEF53 at 0x438 WITHOUT supporting sanity
    //                   fields, so probe_ext must reject.
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    // MBR partition entry 1 type = 0xEE (protective GPT marker)
    buf[0x1C2] = 0xEE;
    // MBR boot signature
    buf[0x1FE] = 0x55;
    buf[0x1FF] = 0xAA;
    // Bare ext magic — sanity fields remain zero.
    buf[0x438] = 0x53;
    buf[0x439] = 0xEF;

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::GptPartitioned,
        "probe_ext must reject magic-only; GPT classification must win",
    );
}

#[test]
fn from_bytes_rejects_ext_when_sanity_fields_are_bogus() {
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    // Plant magic and non-zero blocks/inodes per group, but set
    // log_block_size to an out-of-range value.
    buf[0x438] = 0x53;
    buf[0x439] = 0xEF;
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_LOG_BLOCK_SIZE] = 99; // out of 0..=6
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_BLOCKS_PER_GROUP] = 1;
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_INODES_PER_GROUP] = 1;
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn ext_probe_min_len_matches_block_group_nr_field_end() {
    // The constant must equal the offset of the last byte of
    // s_block_group_nr + 1 — the furthest field the probe reads. Catches
    // arithmetic-operator mutations on the constant expression
    // (e.g. `+` → `-` or `*`).
    assert_eq!(EXT_PROBE_MIN_LEN, 0x45C);
}

#[test]
fn ext_probe_short_buffer_at_minimum_minus_one_returns_unknown() {
    // A buffer one byte short of EXT_PROBE_MIN_LEN lacks the last byte of
    // s_block_group_nr, so the u16 read at 0x45A would index out of
    // bounds. The size check in probe_ext must reject this buffer; any
    // mutation that shrinks EXT_PROBE_MIN_LEN makes the check pass and
    // the read then panics.
    let buf = vec![0u8; EXT_PROBE_MIN_LEN - 1];
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn ext_probe_succeeds_at_exact_minimum_buffer_size() {
    // Buffer of exactly EXT_PROBE_MIN_LEN bytes — the smallest size that
    // fits every probed field, s_block_group_nr included. Catches
    // mutations that grow EXT_PROBE_MIN_LEN (e.g. `+ 2` → `* 2`) which
    // would push the size threshold above the buffer length.
    let mut buf = vec![0u8; EXT_PROBE_MIN_LEN];
    synthesize_ext_superblock(&mut buf);
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Ext
    );
}

#[test]
fn ext_probe_rejects_backup_superblock() {
    // A backup superblock is byte-for-byte a plausible superblock except
    // that s_block_group_nr names the group it lives in. Landing on one
    // partway into a filesystem must not read as a filesystem start.
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_ext_superblock(&mut buf);
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_BLOCK_GROUP_NR
        ..EXT_SUPERBLOCK_OFFSET + SB_S_BLOCK_GROUP_NR + 2]
        .copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
    assert_eq!(ext_backup_superblock_group(&buf), Some(3));
}

#[test]
fn ext_backup_superblock_group_is_none_for_primary_and_non_ext() {
    let mut primary = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_ext_superblock(&mut primary);
    assert_eq!(ext_backup_superblock_group(&primary), None);

    // Same non-zero group number, but no ext magic: not a superblock at
    // all, so no backup diagnosis either.
    let mut not_ext = vec![0u8; FS_DETECT_PROBE_SIZE];
    not_ext[EXT_SUPERBLOCK_OFFSET + SB_S_BLOCK_GROUP_NR
        ..EXT_SUPERBLOCK_OFFSET + SB_S_BLOCK_GROUP_NR + 2]
        .copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(ext_backup_superblock_group(&not_ext), None);

    // Too short to hold s_block_group_nr.
    assert_eq!(
        ext_backup_superblock_group(&primary[..EXT_PROBE_MIN_LEN - 1]),
        None
    );
}

#[test]
fn ext_probe_rejects_log_block_size_above_six() {
    // s_log_block_size of 7 must reject — anchors the `> 6` boundary
    // against `>= 6` (which would reject the valid 6).
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_ext_superblock(&mut buf);
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_LOG_BLOCK_SIZE
        ..EXT_SUPERBLOCK_OFFSET + SB_S_LOG_BLOCK_SIZE + 4]
        .copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn ext_probe_accepts_log_block_size_exactly_six() {
    // s_log_block_size of 6 must pass — anchors `> 6` against `>= 6`.
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];
    synthesize_ext_superblock(&mut buf);
    buf[EXT_SUPERBLOCK_OFFSET + SB_S_LOG_BLOCK_SIZE
        ..EXT_SUPERBLOCK_OFFSET + SB_S_LOG_BLOCK_SIZE + 4]
        .copy_from_slice(&6u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Ext
    );
}

#[test]
fn apfs_probe_min_len_matches_block_size_field_end() {
    // Catches arithmetic-operator mutations on the constant expression
    // at line 85 (e.g. `+ 4` → `- 4` or `* 4`).
    assert_eq!(APFS_PROBE_MIN_LEN, 0x28);
}

#[test]
fn apfs_probe_succeeds_at_minimum_buffer_size() {
    // 0x28 bytes is the smallest buffer that fits nx_block_size at
    // offset 0x24..0x28. Buffer < 512 short-circuits standard detection
    // to BufferTooSmall, but probe_apfs still runs from the diagnose
    // fall-through, so APFS classification can succeed.
    let mut buf = vec![0u8; 0x28];
    buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(b"NXSB");
    buf[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Apfs
    );
}

#[test]
fn apfs_probe_below_minimum_buffer_size_returns_unknown() {
    // A buffer of 0x27 bytes is one short of fitting nx_block_size.
    // Catches `< with <=` (would reject 0x28, the valid minimum) and
    // any mutation that lets a too-short buffer through (which would
    // then panic reading at 0x24..0x28).
    let mut buf = vec![0u8; 0x27];
    buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(b"NXSB");
    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::Unknown
    );
}

#[test]
fn looks_like_ntfs_requires_every_field_zero() {
    // Each row keeps three of the four fields zero and makes the fourth
    // non-zero. The `&&` chain must reject every row; mutating any
    // `&&` to `||` would let three of the four cases through.
    let cases: &[(u16, u8, u16, u16)] = &[(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)];
    for &(reserved, num_fats, root_entry, spf16) in cases {
        let bpb = create_dos_bpb(512, 8, reserved, num_fats, root_entry, 0, spf16, 0);
        assert!(
            !bpb.looks_like_ntfs(),
            "fields (reserved={reserved}, num_fats={num_fats}, root_entry={root_entry}, spf16={spf16}) must not classify as NTFS",
        );
    }

    // Sanity baseline: all-zero still classifies as NTFS-like.
    let ntfs = create_dos_bpb(512, 8, 0, 0, 0, 0, 0, 0);
    assert!(ntfs.looks_like_ntfs());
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

#[test]
fn unknown_diagnosis_reports_exfat_zeroed_bpb_hint_when_bpb_is_all_zero() {
    // OEM "NTFS    " (so ntfs_oem_hint=true, exfat_oem_hint=false) plus
    // an all-zero BPB region. Parse fails at bytes_per_sector=0 and
    // falls through to partition-table parsing, which (no valid entries)
    // returns UnknownFilesystem — exposing the hint flags. This catches
    // both `b == 0 → b != 0` (would flip the zeroed-region check) and
    // `|| → &&` in the exfat_hint combination (would AND the two
    // exfat sub-hints, losing the zeroed-region signal).
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"NTFS    ");
    // BPB region [0x0B..0x40] left all-zero on purpose.

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnknownFilesystem {
            ntfs_oem_hint: true,
            exfat_hint: true,
            bitlocker_hint: false,
            mbr_layout_hint: true,
        })
    );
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
    // Bad filesystem_name — pins `!= with ==` at line 692:34.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.filesystem_name = *b"EXFATXY!";
    assert!(!bs.is_valid());

    // Non-zero byte in must_be_zero — pins `delete !` at line 697:12
    // and `== with !=` at line 697:49.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.must_be_zero[27] = 0xAB;
    assert!(!bs.is_valid());

    // Bad boot_signature — pins `!= with ==` at line 702:38.
    let mut bs = create_exfat_boot_sector(9, 3, 0);
    bs.boot_signature = U16::new(0x1234);
    assert!(!bs.is_valid());

    // bytes_per_sector_shift out of range below — pins `delete !` at
    // line 707:12 (would accept invalid shifts).
    let bs = create_exfat_boot_sector(8, 3, 0);
    assert!(!bs.is_valid());

    // bytes_per_sector_shift out of range above.
    let bs = create_exfat_boot_sector(13, 3, 0);
    assert!(!bs.is_valid());
}

/// Stamp the boot signature into bytes 0x1FE..0x200.
fn stamp_boot_signature(buf: &mut [u8; 512]) {
    buf[510] = 0x55;
    buf[511] = 0xAA;
}

/// Build a DOS BPB-bearing boot sector with the given parameters and OEM.
/// `total_16` is encoded in the 16-bit `total_sectors_16` slot; if zero,
/// `total_32` carries the 32-bit slot.
#[expect(clippy::too_many_arguments, reason = "mirrors the BPB layout")]
fn build_dos_boot_sector(
    oem: [u8; 8],
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    reserved_sectors: u16,
    num_fats: u8,
    root_entry_count: u16,
    total_16: u16,
    spf16: u16,
    total_32: u32,
) -> [u8; 512] {
    let mut buf = [0u8; 512];
    buf[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    buf[3..11].copy_from_slice(&oem);
    buf[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
    buf[0x0D] = sectors_per_cluster;
    buf[0x0E..0x10].copy_from_slice(&reserved_sectors.to_le_bytes());
    buf[0x10] = num_fats;
    buf[0x11..0x13].copy_from_slice(&root_entry_count.to_le_bytes());
    buf[0x13..0x15].copy_from_slice(&total_16.to_le_bytes());
    buf[0x15] = 0xF8;
    buf[0x16..0x18].copy_from_slice(&spf16.to_le_bytes());
    buf[0x18..0x1A].copy_from_slice(&63u16.to_le_bytes());
    buf[0x1A..0x1C].copy_from_slice(&255u16.to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&total_32.to_le_bytes());
    stamp_boot_signature(&mut buf);
    buf
}

fn build_fat16_sector(total_sectors_16: u16, sectors_per_fat_16: u16) -> [u8; 512] {
    // FAT16: 4085 ≤ cluster_count < 65525.
    // With 32000 sectors / 4 spc and 128 spf, cluster_count ≈ 7927.
    let mut buf = build_dos_boot_sector(
        *b"MSDOS5.0",
        512,
        4,
        1,
        2,
        512,
        total_sectors_16,
        sectors_per_fat_16,
        0,
    );
    // Fat16Ebpb: boot signature at 0x26, fs type label at 0x36.
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    buf
}

fn build_fat12_sector() -> [u8; 512] {
    // FAT12: cluster_count < 4085. With 2880 sectors / 1 spc and 9 spf,
    // cluster_count is well below 4085 (matches a 1.44 MB floppy).
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 224, 2880, 9, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    buf
}

fn build_fat32_sector() -> [u8; 512] {
    // FAT32: sectors_per_fat_16 == 0 AND root_entry_count == 0.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 8, 32, 2, 0, 0, 0, 4_194_304);
    // Fat32Ebpb: sectors_per_fat_32 at 0x24, boot_signature at 0x42,
    // filesystem_type at 0x52.
    buf[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
    buf[0x42] = 0x29;
    buf[0x52..0x5A].copy_from_slice(b"FAT32   ");
    buf
}

fn build_ntfs_sector() -> [u8; 512] {
    // NTFS via OEM "NTFS    " (looks_like_ntfs() is true for these fields).
    let mut buf = build_dos_boot_sector(*b"NTFS    ", 512, 8, 0, 0, 0, 0, 0, 0);
    buf[0x28..0x30].copy_from_slice(&1_048_576u64.to_le_bytes());
    buf
}

fn build_hpfs_sector() -> [u8; 512] {
    // HPFS via OEM "HPFS    " — uses Fat16Ebpb layout but a different OEM.
    let mut buf = build_dos_boot_sector(*b"HPFS    ", 512, 1, 1, 2, 512, 2880, 9, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    buf
}

fn build_exfat_sector() -> [u8; 512] {
    // exFAT: OEM "EXFAT   " plus the dedicated exFAT layout in bytes
    // 0..512. The BPB region 0x0B..0x40 must be all zero.
    let mut buf = [0u8; 512];
    buf[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    buf[3..11].copy_from_slice(b"EXFAT   ");
    // 0x0B..0x40 stays all-zero (must_be_zero).
    // Partition offset / volume length at 0x40..0x50.
    buf[0x48..0x50].copy_from_slice(&1_048_576u64.to_le_bytes()); // volume_length
    // bytes_per_sector_shift = 9 → 512.
    buf[0x6C] = 9;
    // sectors_per_cluster_shift = 3 → 8.
    buf[0x6D] = 3;
    buf[0x6E] = 1; // number_of_fats
    buf[0x6F] = 0x80; // drive_select
    stamp_boot_signature(&mut buf);
    buf
}

fn build_mbr_sector_with_partition() -> [u8; 512] {
    let mut buf = [0u8; 512];
    // Partition entry 1 (offset 446): NTFS partition.
    buf[446] = 0x80; // bootable
    buf[446 + 4] = 0x07; // partition_type NTFS/HPFS/exFAT
    buf[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes()); // start_lba
    buf[446 + 12..446 + 16].copy_from_slice(&1_000_000u32.to_le_bytes()); // sector_count
    stamp_boot_signature(&mut buf);
    buf
}

fn build_gpt_protective_sector() -> [u8; 512] {
    let mut buf = [0u8; 512];
    // Partition entry 1: GPT protective marker.
    buf[446 + 4] = crate::partition::MBR_TYPE_GPT_PROTECTIVE;
    buf[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    buf[446 + 12..446 + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    stamp_boot_signature(&mut buf);
    buf
}

#[test]
fn parse_boot_sector_classifies_each_supported_filesystem() {
    // Each variant gets one canonical fixture; we check both the
    // ParsedBootSector variant and DetectedBootSector::from_bytes
    // classification. Together these anchor:
    //  - line 1109 `||` (NTFS detection via OEM ID OR looks_like_ntfs)
    //  - line 1121 `==` & `&&` (FAT32 detection via two zero-field check)
    //  - line 1136 `==` (HPFS detection via OEM prefix)
    //  - line 1150/1156 match arms FAT12/FAT16
    //  - line 1074 `||` & `==` (exFAT detection via OEM OR zeroed BPB)
    //  - line 1076 `==` (exFAT BPB-zeroed all-bytes check)
    //  - the FilesystemType::Fat12 / Fat16 match arms in
    //    try_parse_filesystem.

    let fat12 = build_fat12_sector();
    assert!(matches!(
        parse_boot_sector(&fat12).unwrap(),
        ParsedBootSector::Fat12 { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&fat12),
        DetectedBootSector::Fat12
    );

    let fat16 = build_fat16_sector(32000, 128);
    assert!(matches!(
        parse_boot_sector(&fat16).unwrap(),
        ParsedBootSector::Fat16 { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&fat16),
        DetectedBootSector::Fat16
    );

    let fat32 = build_fat32_sector();
    assert!(matches!(
        parse_boot_sector(&fat32).unwrap(),
        ParsedBootSector::Fat32 { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&fat32),
        DetectedBootSector::Fat32
    );

    let ntfs = build_ntfs_sector();
    assert!(matches!(
        parse_boot_sector(&ntfs).unwrap(),
        ParsedBootSector::Ntfs { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&ntfs),
        DetectedBootSector::Ntfs
    );

    let hpfs = build_hpfs_sector();
    assert!(matches!(
        parse_boot_sector(&hpfs).unwrap(),
        ParsedBootSector::Hpfs { .. }
    ));
    // HPFS is unsupported by DetectedBootSector → maps to Unknown.
    assert_eq!(
        DetectedBootSector::from_bytes(&hpfs),
        DetectedBootSector::Unknown
    );

    let exfat = build_exfat_sector();
    assert!(matches!(
        parse_boot_sector(&exfat).unwrap(),
        ParsedBootSector::ExFat { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&exfat),
        DetectedBootSector::ExFat
    );

    let mbr = build_mbr_sector_with_partition();
    assert!(matches!(
        parse_boot_sector(&mbr).unwrap(),
        ParsedBootSector::Mbr { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&mbr),
        DetectedBootSector::MbrPartitioned
    );

    let gpt = build_gpt_protective_sector();
    assert!(matches!(
        parse_boot_sector(&gpt).unwrap(),
        ParsedBootSector::Gpt { .. }
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&gpt),
        DetectedBootSector::GptPartitioned
    );
}

#[test]
fn ntfs_detection_via_looks_like_ntfs_when_oem_is_not_ntfs() {
    // Mutating line 1109 `||` → `&&` would break detection of NTFS
    // volumes whose OEM ID was overwritten (still valid on-disk: the
    // spec allows arbitrary OEMs and Microsoft formerly warned against
    // OEM-based detection). This anchors the looks_like_ntfs() branch.
    let mut buf = build_ntfs_sector();
    buf[3..11].copy_from_slice(b"GENERIC ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Ntfs { .. }
    ));
}

#[test]
fn fat32_detection_requires_zero_root_entry_and_zero_sectors_per_fat_16() {
    // Both `sectors_per_fat_16 == 0` AND `root_entry_count == 0` must
    // hold for FAT32; mutating either `==` to `!=`, or the inner `&&`
    // to `||`, would misclassify these adjacent edges.
    let buf = build_fat32_sector();
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat32 { .. }
    ));

    // Non-zero root_entry_count → not FAT32 (lands as FAT16/12).
    let mut buf = build_fat32_sector();
    buf[0x11..0x13].copy_from_slice(&512u16.to_le_bytes());
    // The cluster-count calculation now needs a non-zero spf16 to
    // avoid the "FAT32 here" early-return inside determine_fat_type,
    // so set sectors_per_fat_16 too.
    buf[0x16..0x18].copy_from_slice(&128u16.to_le_bytes());
    buf[0x13..0x15].copy_from_slice(&32000u16.to_le_bytes());
    assert!(!matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat32 { .. }
    ));

    // Non-zero sectors_per_fat_16 → not FAT32.
    let mut buf = build_fat32_sector();
    buf[0x16..0x18].copy_from_slice(&128u16.to_le_bytes());
    buf[0x13..0x15].copy_from_slice(&32000u16.to_le_bytes());
    buf[0x11..0x13].copy_from_slice(&512u16.to_le_bytes());
    assert!(!matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat32 { .. }
    ));
}

#[test]
fn hpfs_detection_via_oem_prefix() {
    // Mutates line 1136 `==` → `!=` would swap HPFS detection. The
    // build_hpfs_sector covers the HPFS arm; an "OS2 " prefix is also
    // valid per the implementation and exercises the second `==`.
    let hpfs = build_hpfs_sector();
    assert!(matches!(
        parse_boot_sector(&hpfs).unwrap(),
        ParsedBootSector::Hpfs { .. }
    ));

    let mut os2 = hpfs;
    os2[3..7].copy_from_slice(b"OS2 ");
    assert!(matches!(
        parse_boot_sector(&os2).unwrap(),
        ParsedBootSector::Hpfs { .. }
    ));

    // Non-HPFS OEM with otherwise-identical layout lands as FAT.
    let mut fat = hpfs;
    fat[3..11].copy_from_slice(b"MSDOS5.0");
    let parsed = parse_boot_sector(&fat).unwrap();
    assert!(
        matches!(
            parsed,
            ParsedBootSector::Fat12 { .. } | ParsedBootSector::Fat16 { .. }
        ),
        "non-HPFS OEM should fall through to FAT12/16, got {parsed:?}",
    );
}

#[test]
fn fat12_to_fat16_boundary_at_4085_clusters() {
    // FAT16 begins at 4085 clusters. Anchors line 1232 `<` against
    // `<=`, `==`, `>`.  We choose total_sectors_16 to land just above
    // and just below the boundary.

    // 1 spc, 1 reserved sector, 2 FATs, root_entry_count=16 → 1 root-dir
    // sector (16*32=512). spf16 = 1 → fat_size = 1 sector each. So
    // first_data_sector = 1 + 2*1 + 1 = 4. cluster_count = total - 4.
    // To get 4084 (FAT12) clusters: total = 4088.
    let buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4088, 1, 0);
    let mut buf = buf;
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat12 { .. }
    ));

    // 4085 clusters → FAT16. total = 4089.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4089, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat16 { .. }
    ));
}

#[test]
fn fat16_to_fat32_boundary_uses_cluster_count_threshold() {
    // The FAT16/FAT32 boundary is at 65525 clusters in determine_fat_type.
    // determine_fat_type only runs when sectors_per_fat_16 != 0, so
    // both fixtures here carry a non-zero spf16. Just under the
    // boundary → FAT16; ≥ 65525 → returned as FAT32 from
    // determine_fat_type, but try_parse_filesystem's outer match would
    // then return UnknownFilesystem (FAT32 path requires spf16 == 0).
    // Anchors line 1234 `<` against `<=`, `==`, `>`.

    // 65524 clusters → FAT16. With 1 spc, 0 root entries, 1 reserved, 1
    // FAT, fat_size=1 → first_data_sector = 1+1+0 = 2. total = 65526.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 1, 0, 0, 1, 65526);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat16 { .. }
    ));

    // 65525 clusters → determine_fat_type returns Fat32; the outer
    // match doesn't have a FAT32 arm for FAT16-style layouts, so
    // try_parse_filesystem returns Err(UnknownFilesystem). Falls
    // through to the partition-table path, which also fails (no
    // partition entries), yielding Err(UnknownFilesystem).
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 1, 0, 0, 1, 65527);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_rejects_zero_bytes_per_sector_branch() {
    // bytes_per_sector or sectors_per_cluster of 0 makes the FAT12/16
    // path return UnknownFilesystem at the front of determine_fat_type.
    // try_parse_filesystem's early bytes_per_sector validation catches
    // bps=0 first (InvalidBytesPerSector) — so to actually exercise
    // determine_fat_type's `== 0 || == 0` guard we need a path that
    // bypasses that. Setting spc=0 with a valid bps does the job:
    // bps=512 passes the matches!() guard, then determine_fat_type
    // hits its zero-spc check.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 0, 1, 2, 16, 4096, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    // determine_fat_type → Unknown → outer match returns UnknownFilesystem.
    // Then partition-table fallback runs; no valid partitions → still
    // Err(UnknownFilesystem).
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_requires_non_zero_sectors_per_fat_16() {
    // sectors_per_fat_16 == 0 makes determine_fat_type return Unknown
    // because the FAT32-style EBPB doesn't carry the value here.
    // Anchors line 1210 `!= with ==` — flipping the inequality would
    // claim the value `0` is valid and proceed to a divide-by-zero
    // shaped calculation.
    //
    // Build a layout that isn't FAT32 (non-zero root_entry_count) but
    // has spf16 == 0 — the outer FAT32 branch is gated by
    // root_entry_count == 0, so we go through the FAT12/16 path,
    // which lands in determine_fat_type with spf16 == 0 and returns
    // Unknown.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4096, 0, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_rejects_when_total_sectors_at_or_below_first_data() {
    // Anchors line 1225 `<= with >` — when total_sectors equals the
    // first_data_sector, there are zero data sectors, which is
    // pathological. The function returns Unknown rather than 0
    // clusters → FAT12. Mutated `>` would only reject when
    // total_sectors is strictly less than first_data_sector, letting
    // the boundary value through to determine_fat_type returning
    // FAT12 for `0 < 4085`.
    //
    // Layout: 1 spc, 1 reserved, 2 FATs, root=16 (1 sector), spf16=1
    // → first_data_sector = 1 + 2*1 + 1 = 4.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_multiplies_num_fats_by_fat_size() {
    // first_data_sector = reserved + (num_fats * fat_size) + root_dir_sectors.
    // Mutating `num_fats * fat_size` → `num_fats / fat_size` collapses
    // 2 / 128 to 0, dropping 256 sectors from first_data_sector and
    // shifting cluster_count above the FAT12 threshold. Pick total=4200
    // so the original lands at 3911 clusters (FAT12) and the mutated
    // calculation lands at 4167 (FAT16).
    //
    // Layout: bps=512, spc=1, reserved=1, num_fats=2, root=512 entries
    // (32 root-dir sectors), spf16=128. first_data_orig = 1 + 256 + 32
    // = 289; first_data_mut = 1 + 0 + 32 = 33.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 512, 4200, 128, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat12 { .. }
    ));
}

#[test]
fn determine_fat_type_uses_sectors_per_cluster_to_divide_data_sectors() {
    // Catches `/ with %` and `/ with *` at line 1230 (data_sectors /
    // sectors_per_cluster). With sectors_per_cluster = 8 the original
    // computes cluster_count = data_sectors / 8; `%` would compute
    // data_sectors mod 8 (tiny number, FAT12); `*` would compute
    // data_sectors * 8 (huge, FAT32 territory and the outer match
    // rejects via UnknownFilesystem).
    //
    // Aim for FAT16 territory: spc=8, spf16=64, total=2_000_000.
    // first_data_sector = 1 + 2*64 + 32 = 161. data_sectors = 1_999_839.
    // cluster_count = 1_999_839 / 8 = 249_979 → FAT32 territory →
    // outer FAT16 match rejects → UnknownFilesystem.
    //
    // Mutated `/` → `%`: cluster_count = 1_999_839 % 8 = 7 → FAT12.
    // The fixture asserts the result is NOT FAT12.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 8, 1, 2, 512, 0, 64, 2_000_000);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    let parsed = parse_boot_sector(&buf);
    assert!(
        !matches!(parsed, Ok(ParsedBootSector::Fat12 { .. })),
        "data_sectors / sectors_per_cluster must produce FAT32-sized cluster_count (not FAT12); got {parsed:?}",
    );
}

#[test]
fn from_bytes_rejects_crafted_gpt_with_valid_ext_sanity_fields() {
    // A maliciously-crafted GPT partition-entry area where bytes at
    // 0x438 pass ALL four probe_ext sanity checks (magic + log_block_size
    // + non-zero blocks_per_group + non-zero inodes_per_group). With the
    // old detection order (probe_ext first) this would misclassify the
    // disk as Ext and cause detect_layout to skip partition enumeration.
    let mut buf = vec![0u8; FS_DETECT_PROBE_SIZE];

    // Valid protective MBR:
    buf[0x1C2] = 0xEE; // Partition entry 1 type = GPT protective
    buf[0x1FE] = 0x55; // MBR boot signature
    buf[0x1FF] = 0xAA;

    // Full ext-sanity region:
    synthesize_ext_superblock(&mut buf);

    assert_eq!(
        DetectedBootSector::from_bytes(&buf),
        DetectedBootSector::GptPartitioned,
        "GPT must win over a probe_ext-passing sanity region",
    );
}

/// Geometry of the hand-built filesystem the start-check tests use: 4 KiB
/// blocks, so the group descriptor table begins one block in, at 4096.
const START_CHECK_BLOCK_SIZE: usize = 4096;
const START_CHECK_BLOCKS_COUNT: u32 = 8192;
const START_CHECK_BLOCKS_PER_GROUP: u32 = 8192;
const START_CHECK_INODES_PER_GROUP: u32 = 2048;
const START_CHECK_INODE_SIZE: u16 = 256;
const START_CHECK_UUID: [u8; 16] = [0x11; 16];

/// A filesystem start: superblock at 1024, group-0 descriptor at 4096, with
/// the `GDT_CSUM` CRC-16 the superblock's features promise.
///
/// Every value is one a real e2fsprogs run could have written, because the
/// point of the check is that only such a layout passes it.
fn build_ext_start() -> std::vec::Vec<u8> {
    let mut buf = std::vec![0_u8; 2 * START_CHECK_BLOCK_SIZE];
    let sb = 1024;
    buf[sb + 0x04..sb + 0x08].copy_from_slice(&START_CHECK_BLOCKS_COUNT.to_le_bytes());
    buf[sb + 0x14..sb + 0x18].copy_from_slice(&0_u32.to_le_bytes()); // s_first_data_block
    buf[sb + 0x18..sb + 0x1C].copy_from_slice(&2_u32.to_le_bytes()); // s_log_block_size
    buf[sb + 0x20..sb + 0x24].copy_from_slice(&START_CHECK_BLOCKS_PER_GROUP.to_le_bytes());
    buf[sb + 0x28..sb + 0x2C].copy_from_slice(&START_CHECK_INODES_PER_GROUP.to_le_bytes());
    buf[sb + 0x38..sb + 0x3A].copy_from_slice(&0xEF53_u16.to_le_bytes());
    buf[sb + 0x4C..sb + 0x50].copy_from_slice(&1_u32.to_le_bytes()); // s_rev_level
    buf[sb + 0x58..sb + 0x5A].copy_from_slice(&START_CHECK_INODE_SIZE.to_le_bytes());
    buf[sb + 0x5A..sb + 0x5C].copy_from_slice(&0_u16.to_le_bytes()); // s_block_group_nr
    buf[sb + 0x64..sb + 0x68].copy_from_slice(&0x10_u32.to_le_bytes()); // GDT_CSUM
    buf[sb + 0x68..sb + 0x78].copy_from_slice(&START_CHECK_UUID);

    let desc = START_CHECK_BLOCK_SIZE;
    buf[desc..desc + 4].copy_from_slice(&100_u32.to_le_bytes()); // bg_block_bitmap_lo
    buf[desc + 0x04..desc + 0x08].copy_from_slice(&101_u32.to_le_bytes()); // bg_inode_bitmap_lo
    buf[desc + 0x08..desc + 0x0C].copy_from_slice(&102_u32.to_le_bytes()); // bg_inode_table_lo
    buf[desc + 0x0C..desc + 0x0E].copy_from_slice(&1000_u16.to_le_bytes()); // bg_free_blocks
    buf[desc + 0x0E..desc + 0x10].copy_from_slice(&500_u16.to_le_bytes()); // bg_free_inodes
    buf[desc + 0x10..desc + 0x12].copy_from_slice(&2_u16.to_le_bytes()); // bg_used_dirs
    buf[desc + 0x12..desc + 0x14].copy_from_slice(&0x0001_u16.to_le_bytes()); // bg_flags
    buf[desc + 0x1C..desc + 0x1E].copy_from_slice(&10_u16.to_le_bytes()); // bg_itable_unused

    let checksum = start_check_descriptor_crc16(&buf[desc..desc + 32]);
    buf[desc + 0x1E..desc + 0x20].copy_from_slice(&checksum.to_le_bytes());
    buf
}

/// The `GDT_CSUM` CRC-16 over group 0's descriptor, computed the way the
/// kernel does: UUID, then the group number, then the descriptor with its
/// own checksum field stepped over rather than zeroed.
fn start_check_descriptor_crc16(desc: &[u8]) -> u16 {
    let mut crc = ext4_crc16(0xFFFF, &START_CHECK_UUID);
    crc = ext4_crc16(crc, &0_u32.to_le_bytes());
    crc = ext4_crc16(crc, &desc[..0x1E]);
    ext4_crc16(crc, &desc[0x20..])
}

#[test]
fn the_crc16_path_checksums_a_real_gdt_csum_descriptor() {
    // Group 0 of an Android /data volume with `GDT_CSUM` and no
    // `METADATA_CSUM`, lifted from a real image. The two ext4 checksum paths
    // treat `bg_checksum` differently — zeroed stand-in for CRC-32C, skipped
    // for CRC-16 — and only the skipping form reproduces what mke2fs wrote.
    let uuid: [u8; 16] = [
        0x57, 0xf8, 0xf4, 0xbc, 0xab, 0xf4, 0x65, 0x5f, 0xbf, 0x67, 0x94, 0x6f, 0xc0, 0xf9, 0xf2,
        0x5b,
    ];
    let desc: [u8; 32] = [
        0x01, 0x01, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x7e, 0x16, 0x74,
        0x1d, 0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xde, 0x58,
    ];
    let mut crc = ext4_crc16(0xFFFF, &uuid);
    crc = ext4_crc16(crc, &0_u32.to_le_bytes());
    crc = ext4_crc16(crc, &desc[..0x1E]);
    assert_eq!(crc, u16::from_le_bytes([desc[0x1E], desc[0x1F]]));
}

#[test]
fn checksum_helpers_match_the_published_vectors() {
    // The same vector fs-ext's checksum tests pin: the kernel's raw
    // accumulation of "123456789" is the standard CRC-32C inverted.
    assert_eq!(ext4_crc32c(!0, b"123456789"), 0x1CF9_6D7C);
    // ext4.img's stored s_checksum_seed for a UUID of all 0x33 bytes.
    assert_eq!(ext4_crc32c(!0, &[0x33; 16]), 0x36F1_3DED);
    // CRC-16/ARC and CRC-16/MODBUS differ only in their initial value, and
    // both are published check values for this polynomial.
    assert_eq!(ext4_crc16(0x0000, b"123456789"), 0xBB3D);
    assert_eq!(ext4_crc16(0xFFFF, b"123456789"), 0x4B37);
}

#[test]
fn a_superblock_followed_by_its_descriptor_table_is_a_filesystem_start() {
    assert_eq!(
        ext_start_check(&build_ext_start()),
        ExtStartCheck::Confirmed
    );
}

#[test]
fn a_descriptor_whose_bitmap_lies_outside_the_filesystem_is_not_a_start() {
    let mut buf = build_ext_start();
    let desc = START_CHECK_BLOCK_SIZE;
    // 0xFFFFFFFF is what an all-ones block-allocation bitmap looks like when
    // it is read as a descriptor: far past s_blocks_count.
    buf[desc..desc + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    assert_eq!(ext_start_check(&buf), ExtStartCheck::Unconfirmed);
}

#[test]
fn a_superblock_followed_by_an_inode_table_is_not_a_start() {
    // What actually follows a journalled copy of block 0: the next block of
    // whatever the journal was recording. Directory inode, one block long,
    // with a plausible 2011 access time.
    let mut buf = build_ext_start();
    let desc = START_CHECK_BLOCK_SIZE;
    buf[desc..desc + 2].copy_from_slice(&0x41C0_u16.to_le_bytes()); // i_mode
    buf[desc + 0x02..desc + 0x04].copy_from_slice(&0_u16.to_le_bytes()); // i_uid
    buf[desc + 0x04..desc + 0x08].copy_from_slice(&0x0000_1000_u32.to_le_bytes()); // i_size
    buf[desc + 0x08..desc + 0x0C].copy_from_slice(&0x4EBD_02D2_u32.to_le_bytes()); // i_atime
    assert_eq!(ext_start_check(&buf), ExtStartCheck::Unconfirmed);
}

#[test]
fn a_buffer_that_stops_before_the_descriptor_decides_nothing() {
    let buf = build_ext_start();
    assert_eq!(
        ext_start_check(&buf[..2048]),
        ExtStartCheck::Inconclusive,
        "a short read is not evidence either way",
    );
}

#[test]
fn a_structurally_sound_descriptor_with_a_wrong_checksum_is_not_a_start() {
    let mut buf = build_ext_start();
    let checksum = START_CHECK_BLOCK_SIZE + 0x1E;
    buf[checksum] ^= 0xFF;
    assert_eq!(ext_start_check(&buf), ExtStartCheck::Unconfirmed);
}

/// Block the hand-built descriptor points its inode table at, and the byte
/// offset of inode 2 that follows from it: one inode into that block.
const START_CHECK_INODE_TABLE_BLOCK: u64 = 102;
const START_CHECK_ROOT_INODE_OFFSET: u64 =
    START_CHECK_INODE_TABLE_BLOCK * START_CHECK_BLOCK_SIZE as u64 + START_CHECK_INODE_SIZE as u64;

/// A root inode as mke2fs writes it: `drwxr-xr-x`, three links (`.`, `..`
/// from itself, and the parent's entry), one block of directory data, alive.
fn build_root_inode() -> std::vec::Vec<u8> {
    let mut inode = std::vec![0_u8; usize::from(START_CHECK_INODE_SIZE)];
    inode[0x00..0x02].copy_from_slice(&0x41ED_u16.to_le_bytes()); // i_mode
    inode[0x04..0x08].copy_from_slice(&4096_u32.to_le_bytes()); // i_size_lo
    inode[0x1A..0x1C].copy_from_slice(&3_u16.to_le_bytes()); // i_links_count
    inode
}

#[test]
fn a_root_inode_reads_as_the_directory_it_is() {
    assert!(ext_root_inode_plausible(&build_root_inode()));
}

#[test]
fn the_root_inode_check_needs_a_whole_base_inode() {
    let inode = build_root_inode();
    assert!(
        !ext_root_inode_plausible(&inode[..127]),
        "under 128 bytes there is no inode to judge",
    );
    assert!(ext_root_inode_plausible(&inode[..128]));
}

#[test]
fn garbage_where_the_root_inode_should_be_is_not_a_root_inode() {
    // The three things actually found at a wrong inode-table address: an
    // all-ones bitmap block, an unwritten one, and a regular file — which is
    // what a *right* address in the wrong filesystem tends to hold.
    let mut regular = build_root_inode();
    regular[0x00..0x02].copy_from_slice(&0x81A4_u16.to_le_bytes()); // -rw-r--r--
    for (name, inode) in [
        ("0xFF fill", std::vec![0xFF_u8; 256]),
        ("all zero", std::vec![0_u8; 256]),
        ("a regular file", regular),
    ] {
        assert!(
            !ext_root_inode_plausible(&inode),
            "{name} is not the root directory",
        );
    }
}

#[test]
fn a_deleted_or_unlinked_root_inode_is_not_one() {
    let mut deleted = build_root_inode();
    deleted[0x14..0x18].copy_from_slice(&0x4EBD_02D2_u32.to_le_bytes()); // i_dtime
    assert!(
        !ext_root_inode_plausible(&deleted),
        "a live root never has a deletion time"
    );

    let mut unlinked = build_root_inode();
    unlinked[0x1A..0x1C].copy_from_slice(&1_u16.to_le_bytes()); // i_links_count
    assert!(
        !ext_root_inode_plausible(&unlinked),
        "the root always has at least `.` and `..`"
    );

    let mut empty = build_root_inode();
    empty[0x04..0x08].copy_from_slice(&0_u32.to_le_bytes()); // i_size_lo
    assert!(
        !ext_root_inode_plausible(&empty),
        "a directory occupies at least one block"
    );
}

#[test]
fn the_root_inode_location_follows_the_descriptor_to_the_inode_table() {
    let location = ext_root_inode_location(&build_ext_start()).expect("a confirmed start");
    assert_eq!(location.offset, START_CHECK_ROOT_INODE_OFFSET);
    assert_eq!(location.len, u32::from(START_CHECK_INODE_SIZE));
}

#[test]
fn only_a_confirmed_start_has_a_root_inode_to_locate() {
    let mut buf = build_ext_start();
    let checksum = START_CHECK_BLOCK_SIZE + 0x1E;
    buf[checksum] ^= 0xFF;
    assert_eq!(ext_start_check(&buf), ExtStartCheck::Unconfirmed);
    assert!(
        ext_root_inode_location(&buf).is_none(),
        "an unconfirmed table's inode-table pointer is not worth following",
    );
    assert!(ext_root_inode_location(&buf[..2048]).is_none());
}

#[test]
fn every_ext_fixture_has_a_readable_root_inode_where_it_says() {
    // The false-negative guard for the root-inode check: it may reject
    // whatever it likes, but never a filesystem mkfs actually wrote, because
    // rejecting one hides the only mountable thing in an image.
    for (path, image) in ext_fixtures() {
        // 68 KiB reaches the first descriptor of even a 64 KiB-block
        // filesystem, which is the largest ext supports.
        let prefix = &image[..image.len().min(68 * 1024)];
        let location = ext_root_inode_location(prefix)
            .unwrap_or_else(|| std::panic!("{} is a real ext filesystem", path.display()));
        let start = usize::try_from(location.offset).expect("offset fits");
        let end = start + usize::try_from(location.len).expect("length fits");
        assert!(
            end <= image.len(),
            "{} is {} bytes and puts its root inode at {start}",
            path.display(),
            image.len(),
        );
        assert!(
            ext_root_inode_plausible(&image[start..end]),
            "{} has its root directory at {start} and the check must see it",
            path.display(),
        );
    }
}

#[test]
fn the_check_confirms_the_start_of_every_ext_fixture() {
    // The false-negative guard: whatever the check rejects, it must never
    // reject a filesystem that mkfs actually wrote.
    for (path, image) in ext_fixtures() {
        // 68 KiB reaches the first descriptor of even a 64 KiB-block
        // filesystem, which is the largest ext supports.
        let prefix = &image[..image.len().min(68 * 1024)];
        assert_eq!(
            ext_start_check(prefix),
            ExtStartCheck::Confirmed,
            "{} is a real ext filesystem and must be recognised as one",
            path.display(),
        );
    }
}

/// Every generated ext fixture, read whole.
///
/// The images are produced by `testdata/gen-fixtures.sh` and gitignored, so
/// a clean checkout simply has nothing here and the tests that iterate this
/// pass vacuously; the count goes to stderr so a skip is visible rather than
/// silent.
fn ext_fixtures() -> std::vec::Vec<(std::path::PathBuf, std::vec::Vec<u8>)> {
    let testdata =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/fs-ext/testdata");
    let Ok(entries) = std::fs::read_dir(&testdata) else {
        std::eprintln!("no ext fixtures in {}", testdata.display());
        return std::vec::Vec::new();
    };
    let mut fixtures = std::vec::Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("img") {
            continue;
        }
        if let Ok(image) = std::fs::read(&path) {
            fixtures.push((path, image));
        }
    }
    std::eprintln!("read {} ext fixture(s)", fixtures.len());
    fixtures
}

#[derive(Clone, Copy)]
enum TestByteOrder {
    Little,
    Big,
}

fn write_qnx6_u32(target: &mut [u8], offset: usize, value: u32, order: TestByteOrder) {
    let bytes = match order {
        TestByteOrder::Little => value.to_le_bytes(),
        TestByteOrder::Big => value.to_be_bytes(),
    };
    target[offset..offset + bytes.len()].copy_from_slice(&bytes);
}

fn qnx6_detection_probe(order: TestByteOrder) -> std::vec::Vec<u8> {
    let mut probe = std::vec![0_u8; FS_DETECT_PROBE_SIZE];
    let superblock_offset = usize::try_from(qnx6::BOOT_AREA_SIZE).expect("QNX6 offset fits usize");
    let superblock = &mut probe[superblock_offset..];
    write_qnx6_u32(superblock, 0, qnx6::SUPERBLOCK_MAGIC, order);
    write_qnx6_u32(superblock, 0x30, 1024, order);
    write_qnx6_u32(superblock, 0x34, 100, order);
    write_qnx6_u32(superblock, 0x38, 40, order);
    write_qnx6_u32(superblock, 0x3c, 1000, order);
    write_qnx6_u32(superblock, 0x40, 250, order);
    probe
}

#[test]
fn qnx6_detection_accepts_both_disk_byte_orders() {
    for order in [TestByteOrder::Little, TestByteOrder::Big] {
        let probe = qnx6_detection_probe(order);
        let detected = DetectedBootSector::from_bytes(&probe);
        assert_eq!(detected, DetectedBootSector::Qnx6);
        assert!(detected.is_filesystem());
        assert!(!detected.is_partition_table());
    }
}

#[test]
fn qnx6_detection_requires_complete_plausible_geometry() {
    let valid = qnx6_detection_probe(TestByteOrder::Little);
    let offset = usize::try_from(qnx6::BOOT_AREA_SIZE).expect("offset fits usize");
    let superblock = &valid[offset..offset + qnx6::SUPERBLOCK_PROBE_SIZE];
    assert!(qnx6::is_superblock(superblock));
    assert!(!qnx6::is_superblock(&superblock[..superblock.len() - 1]));

    let mut bad_block_size = valid.clone();
    bad_block_size[offset + 0x30..offset + 0x34].copy_from_slice(&768_u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&bad_block_size),
        DetectedBootSector::Unknown
    );

    let mut too_many_free_blocks = valid;
    too_many_free_blocks[offset + 0x40..offset + 0x44].copy_from_slice(&1001_u32.to_le_bytes());
    assert_eq!(
        DetectedBootSector::from_bytes(&too_many_free_blocks),
        DetectedBootSector::Unknown
    );
}

#[test]
fn qnx6_declared_volume_size_includes_both_superblock_areas() {
    let probe = qnx6_detection_probe(TestByteOrder::Little);
    let offset = usize::try_from(qnx6::BOOT_AREA_SIZE).expect("offset fits usize");
    let expected = 1000_u64 * 1024 + qnx6::DATA_AREA_OFFSET + qnx6::SUPERBLOCK_AREA_SIZE;
    assert_eq!(
        DetectedBootSector::Qnx6.declared_volume_size(&probe),
        Some(expected)
    );
    assert_eq!(
        qnx6::superblock_volume_size(&probe[offset..]),
        Some(expected)
    );
}

#[test]
fn qnx6_superblock_wins_over_its_implausible_mbr_shaped_boot_loader() {
    let mut probe = qnx6_detection_probe(TestByteOrder::Little);
    let partition_entry = 0x1BE;
    probe[partition_entry] = 0x56;
    probe[partition_entry + 4] = 0xB1;
    probe[partition_entry + 8..partition_entry + 12].copy_from_slice(&1_u32.to_le_bytes());
    probe[partition_entry + 12..partition_entry + 16].copy_from_slice(&100_u32.to_le_bytes());
    probe[510] = 0x55;
    probe[511] = 0xAA;

    assert!(matches!(
        parse_boot_sector(&probe),
        Ok(ParsedBootSector::Mbr { .. })
    ));
    assert_eq!(
        DetectedBootSector::from_bytes(&probe),
        DetectedBootSector::Qnx6
    );
}

#[test]
fn a_plausible_mbr_wins_over_qnx_shaped_bytes_later_in_the_disk() {
    let mut probe = qnx6_detection_probe(TestByteOrder::Little);
    let partition_entry = 0x1BE;
    probe[partition_entry + 4] = 0xB1;
    probe[partition_entry + 8..partition_entry + 12].copy_from_slice(&1_u32.to_le_bytes());
    probe[partition_entry + 12..partition_entry + 16].copy_from_slice(&100_u32.to_le_bytes());
    probe[510] = 0x55;
    probe[511] = 0xAA;

    assert_eq!(
        DetectedBootSector::from_bytes(&probe),
        DetectedBootSector::MbrPartitioned
    );
}

#[test]
fn a_valid_filesystem_boot_sector_wins_over_qnx_shaped_later_bytes() {
    let mut probe = qnx6_detection_probe(TestByteOrder::Little);
    let ntfs = build_dos_boot_sector(*b"NTFS    ", 512, 8, 0, 0, 0, 0, 0, 0);
    probe[..ntfs.len()].copy_from_slice(&ntfs);

    assert_eq!(
        DetectedBootSector::from_bytes(&probe),
        DetectedBootSector::Ntfs
    );
}
