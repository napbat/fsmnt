//! The geometry of F2FS that the detection uses.
//!
//! This module only finds a volume and its size. The checksums and everything else
//! belong to the crate `fs-f2fs`.
//!
//! A volume has two copies of the superblock, in its first two blocks. Both have the
//! same content, so a copy does not tell which one it is. If the first one is damaged,
//! the place of the checkpoint shows where the volume starts.

use crate::bytes::{le_u32, le_u64};

/// The offset of a superblock in its block, and so the offset of the first one in the
/// volume.
pub const SUPERBLOCK_OFFSET: u64 = 1024;

/// The magic number at the start of a superblock.
pub const SUPERBLOCK_MAGIC: u32 = 0xF2F5_2010;

/// The bytes of a superblock that [`volume_size`] needs, from its start to the first
/// entry of its device list.
pub const SUPERBLOCK_PROBE_SIZE: usize = DEVICES + DEVICE_SIZE;

/// The bytes of a checkpoint that [`is_checkpoint`] needs.
pub const CHECKPOINT_PROBE_SIZE: usize = 168;

/// The offsets of the second superblock in a volume, for each size of a block from
/// 4 KiB to 64 KiB.
pub const SECOND_SUPERBLOCK_OFFSETS: [u64; 5] = [
    (1 << 12) + SUPERBLOCK_OFFSET,
    (1 << 13) + SUPERBLOCK_OFFSET,
    (1 << 14) + SUPERBLOCK_OFFSET,
    (1 << 15) + SUPERBLOCK_OFFSET,
    (1 << 16) + SUPERBLOCK_OFFSET,
];

/// A segment has this number of blocks.
const LOG_BLOCKS_PER_SEGMENT: u32 = 9;
/// The list of the devices. An entry has a path of 64 bytes and the number of
/// segments.
const DEVICES: usize = 2201;
const DEVICE_SIZE: usize = 68;

/// Returns the logarithm of the block size, if `superblock` has the magic number and
/// its geometry is possible.
fn log_block_size(superblock: &[u8]) -> Option<u32> {
    if superblock.len() < SUPERBLOCK_PROBE_SIZE || le_u32(superblock, 0) != SUPERBLOCK_MAGIC {
        return None;
    }
    let log_block_size = le_u32(superblock, 16);
    let is_possible = (12..=16).contains(&log_block_size)
        && le_u32(superblock, 20) == LOG_BLOCKS_PER_SEGMENT
        && le_u32(superblock, 48) != 0
        // The checkpoint is the first area.
        && le_u32(superblock, 72) == le_u32(superblock, 76);
    is_possible.then_some(log_block_size)
}

/// Returns whether `superblock` starts with an F2FS superblock.
#[must_use]
pub fn is_superblock(superblock: &[u8]) -> bool {
    log_block_size(superblock).is_some()
}

/// Returns whether `superblock` can be the second copy of a volume when it is
/// `offset` bytes after the start of the volume.
///
/// The first copy of another volume, which starts one block later, looks the same.
/// [`checkpoint_offsets`] tells how to distinguish them.
#[must_use]
pub fn is_second_superblock(superblock: &[u8], offset: u64) -> bool {
    log_block_size(superblock).is_some_and(|log| (1 << log) + SUPERBLOCK_OFFSET == offset)
}

/// Returns the offsets of both checkpoints in the volume of a superblock. At least one
/// of them must be an [`is_checkpoint`].
#[must_use]
pub fn checkpoint_offsets(superblock: &[u8]) -> Option<[u64; 2]> {
    let log_block_size = log_block_size(superblock)?;
    let first = u64::from(le_u32(superblock, 76));
    let second = first + (1 << LOG_BLOCKS_PER_SEGMENT);
    Some([first, second].map(|block| block << log_block_size))
}

/// Returns whether `block` starts with a checkpoint of the volume of `superblock`.
#[must_use]
pub fn is_checkpoint(block: &[u8], superblock: &[u8]) -> bool {
    let Some(log_block_size) = log_block_size(superblock) else {
        return false;
    };
    if block.len() < CHECKPOINT_PROBE_SIZE {
        return false;
    }
    let [version, user_blocks, valid_blocks] = [0, 8, 16].map(|at| le_u64(block, at));
    let pack_blocks = le_u32(block, 136);
    let checksum_offset = le_u32(block, 164);
    version != 0
        && valid_blocks <= user_blocks
        && (1..=le_u64(superblock, 36)).contains(&user_blocks)
        && (3..=1 << LOG_BLOCKS_PER_SEGMENT).contains(&pack_blocks)
        && (192..=(1 << log_block_size) - 4).contains(&checksum_offset)
}

/// Returns the size in bytes of the volume of `superblock`, or of its first device if
/// it has several.
#[must_use]
pub fn volume_size(superblock: &[u8]) -> Option<u64> {
    let log_block_size = log_block_size(superblock)?;
    let blocks = if superblock[DEVICES] == 0 {
        le_u64(superblock, 36)
    } else {
        // The blocks before the first segment are also on the first device.
        let segments = u64::from(le_u32(superblock, DEVICES + DEVICE_SIZE - 4));
        (segments << LOG_BLOCKS_PER_SEGMENT) + u64::from(le_u32(superblock, 72))
    };
    blocks.checked_mul(1 << log_block_size)
}

/// Returns the bytes of a volume from its first superblock.
pub(super) fn first_superblock(volume: &[u8]) -> &[u8] {
    const START: usize = 1024;
    volume.get(START..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::DetectedBootSector;

    fn superblock() -> Vec<u8> {
        let mut bytes = vec![0; SUPERBLOCK_PROBE_SIZE];
        for (at, value) in [
            (0, SUPERBLOCK_MAGIC),
            (16, 12),
            (20, 9),
            (36, 16_384),
            (48, 31),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for at in [72, 76] {
            bytes[at..at + 4].copy_from_slice(&512_u32.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn the_first_superblock_gives_the_format_and_the_size() {
        let mut volume = vec![0; 1024];
        volume.extend(superblock());
        let detected = DetectedBootSector::from_bytes(&volume);
        assert_eq!(detected, DetectedBootSector::F2fs);
        assert_eq!(detected.declared_volume_size(&volume), Some(64 << 20));
        volume[1024 + 20] = 10;
        assert_eq!(
            DetectedBootSector::from_bytes(&volume),
            DetectedBootSector::Unknown
        );
    }

    #[test]
    fn a_volume_over_several_devices_has_the_size_of_the_first_one() {
        let mut bytes = superblock();
        bytes[DEVICES..DEVICES + 4].copy_from_slice(b"/dev");
        bytes[DEVICES + 64..].copy_from_slice(&3_u32.to_le_bytes());
        assert_eq!(volume_size(&bytes), Some(4 * 512 * 4096));
    }

    #[test]
    fn the_second_superblock_is_in_the_second_block() {
        let bytes = superblock();
        let found = SECOND_SUPERBLOCK_OFFSETS.map(|offset| is_second_superblock(&bytes, offset));
        assert_eq!(found, [true, false, false, false, false]);
        assert_eq!(checkpoint_offsets(&bytes), Some([2 << 20, 4 << 20]));
    }
}
