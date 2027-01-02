//! The `BitLocker` detection.

use super::*;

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
fn a_to_go_volume_is_not_the_fat_volume_that_hides_it() {
    let mut sector = [0u8; 512];
    sector[3..11].copy_from_slice(b"MSWIN4.1");
    sector[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    sector[0x0D] = 2;
    sector[0x10] = 2;
    sector[0x20..0x24].copy_from_slice(&204_800_u32.to_le_bytes());
    sector[510..].copy_from_slice(&[0x55, 0xAA]);
    assert_eq!(
        DetectedBootSector::from_bytes(&sector),
        DetectedBootSector::Fat32
    );

    sector[BITLOCKER_TO_GO_OFFSET..][..16].copy_from_slice(&BITLOCKER_IDENTIFIER);
    let Ok(ParsedBootSector::BitLocker { total_sectors, .. }) = parse_boot_sector(&sector) else {
        panic!("the identifier is there");
    };
    assert_eq!(total_sectors, 204_800);
}
