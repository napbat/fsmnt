//! `BootSectorHeader`.

use super::*;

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
