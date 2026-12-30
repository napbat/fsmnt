//! The ext superblock probe.

use super::*;
use crate::boot_sector::ext::{
    EXT_PROBE_MIN_LEN, EXT_SUPERBLOCK_OFFSET, SB_S_BLOCK_GROUP_NR, SB_S_BLOCKS_PER_GROUP,
    SB_S_INODES_PER_GROUP, SB_S_LOG_BLOCK_SIZE,
};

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
