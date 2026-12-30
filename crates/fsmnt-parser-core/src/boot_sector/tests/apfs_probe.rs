//! The APFS container probe.

use super::*;

fn synthesize_apfs_superblock(buf: &mut [u8]) {
    // obj_phys_t object type at 0x18: OBJECT_TYPE_NX_SUPERBLOCK (0x01).
    buf[0x18..0x1C].copy_from_slice(&1u32.to_le_bytes());
    // nx_magic at 0x20: "NXSB".
    buf[0x20..0x24].copy_from_slice(b"NXSB");
    // nx_block_size at 0x24: 4 KiB.
    buf[0x24..0x28].copy_from_slice(&4096u32.to_le_bytes());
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
fn apfs_probe_min_len_matches_block_size_field_end() {
    // Catches arithmetic-operator mutations on the constant expression
    // (e.g. `+ 4` → `- 4` or `* 4`).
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
