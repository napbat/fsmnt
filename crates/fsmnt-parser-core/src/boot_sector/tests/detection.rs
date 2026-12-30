//! The boot sector classification.

mod types;

use super::*;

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
    //  - `||` (NTFS detection via OEM ID OR looks_like_ntfs)
    //  - `==` & `&&` (FAT32 detection via two zero-field check)
    //  - `==` (HPFS detection via OEM prefix)
    //  - the match arms FAT12/FAT16
    //  - `||` & `==` (exFAT detection via OEM OR zeroed BPB)
    //  - `==` (exFAT BPB-zeroed all-bytes check)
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
    // Mutating `||` → `&&` would break detection of NTFS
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
    // Mutating `==` → `!=` would swap HPFS detection. The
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
