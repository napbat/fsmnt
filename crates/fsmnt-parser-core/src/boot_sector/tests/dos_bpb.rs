//! `DosBpb`.

use super::*;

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
