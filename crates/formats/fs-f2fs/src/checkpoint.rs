//! The checkpoint packs, and what they say about the node address table (NAT).

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use crate::checksum::{checksum, update};
use crate::device::Devices;
use crate::io::ReadAt;
use crate::superblock::{BLOCKS_PER_SEGMENT, LOG_BLOCKS_PER_SEGMENT, feature};
use crate::{F2fsError, F2fsSuperblock, Result};

const FLAG_UNMOUNTED: u32 = 0x1;
const FLAG_COMPACT_SUMMARY: u32 = 0x4;
const FLAG_FAST_BOOT: u32 = 0x20;
const FLAG_CRC_RECOVERY: u32 = 0x40;
const FLAG_NO_CRC_RECOVERY: u32 = 0x200;
const FLAG_LARGE_NAT_BITMAP: u32 = 0x400;
const FLAG_DISABLED: u32 = 0x1000;

/// The fields before the bitmaps have this size.
const BITMAP_OFFSET: usize = 192;
/// The segment that gets the node blocks of files after the checkpoint.
const WARM_NODE: usize = 1;
/// The current segments with a summary: three for data and three for nodes.
const DATA_SEGMENTS: u32 = 3;
const ALL_SEGMENTS: u32 = 6;

const SUMMARY_SIZE: usize = 7;
const SUMMARY_FOOTER_SIZE: usize = 5;
pub(crate) const NAT_ENTRY_SIZE: usize = 9;
const JOURNAL_ENTRY_SIZE: usize = 4 + NAT_ENTRY_SIZE;

/// Where a node is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NodeAddress {
    /// The inode that the node belongs to.
    pub(crate) inode: u32,
    /// The address of its block. Zero means that the node does not exist.
    pub(crate) block: u32,
}

impl NodeAddress {
    pub(crate) fn parse(entry: &[u8]) -> Self {
        Self {
            inode: le_u32(entry, 1),
            block: le_u32(entry, 5),
        }
    }
}

/// The newest valid checkpoint of a volume.
#[derive(Clone, Eq, PartialEq)]
pub struct F2fsCheckpoint {
    version: u64,
    flags: u32,
    /// 0 or 1.
    pack: u32,
    user_block_count: u64,
    valid_block_count: u64,
    valid_node_count: u32,
    valid_inode_count: u32,
    elapsed_time: u64,
    crc: u32,
    next_warm_node: u32,
    nat_bitmap: Vec<u8>,
    /// The changes of the NAT that are only in the checkpoint, by node number.
    nat_journal: Vec<(u32, NodeAddress)>,
}

impl fmt::Debug for F2fsCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("F2fsCheckpoint")
            .field("version", &self.version)
            .field("flags", &format_args!("{:#x}", self.flags))
            .field("pack", &self.pack)
            .field("user_block_count", &self.user_block_count)
            .field("valid_block_count", &self.valid_block_count)
            .finish_non_exhaustive()
    }
}

impl F2fsCheckpoint {
    /// Reads the newest checkpoint that is valid.
    pub(crate) fn read<R: ReadAt>(
        devices: &Devices<R>,
        superblock: &F2fsSuperblock,
    ) -> Result<Self> {
        let first = Pack::read(devices, superblock, 0);
        let second = Pack::read(devices, superblock, 1);
        let (newer, older) = match (first, second) {
            (Err(F2fsError::OutOfMemory), _) | (_, Err(F2fsError::OutOfMemory)) => {
                return Err(F2fsError::OutOfMemory);
            }
            (Err(error), Err(_)) => return Err(error),
            (Ok(pack), Err(_)) | (Err(_), Ok(pack)) => (pack, None),
            // The version can overflow, so only the difference has a meaning.
            (Ok(first), Ok(second)) => {
                if second.version.wrapping_sub(first.version).cast_signed() > 0 {
                    (second, Some(first))
                } else {
                    (first, Some(second))
                }
            }
        };
        match (newer.load(devices, superblock), older) {
            (Err(error), Some(older)) if error.is_damage() => older.load(devices, superblock),
            (result, _) => result,
        }
    }

    /// Returns the version of the checkpoint. Each new one is larger by one.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Returns the raw flags.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// Returns whether the volume was unmounted after the checkpoint. If not,
    /// there can be newer changes after it.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.flags & FLAG_UNMOUNTED != 0
    }

    /// Returns the number of blocks for files and their metadata.
    #[must_use]
    pub const fn user_block_count(&self) -> u64 {
        self.user_block_count
    }

    /// Returns the number of blocks that are in use.
    #[must_use]
    pub const fn valid_block_count(&self) -> u64 {
        self.valid_block_count
    }

    /// Returns the number of free blocks.
    #[must_use]
    pub const fn free_block_count(&self) -> u64 {
        self.user_block_count.saturating_sub(self.valid_block_count)
    }

    /// Returns the number of inodes.
    #[must_use]
    pub const fn valid_inode_count(&self) -> u32 {
        self.valid_inode_count
    }

    /// Returns the number of nodes: the inodes and their address blocks.
    #[must_use]
    pub const fn valid_node_count(&self) -> u32 {
        self.valid_node_count
    }

    /// Returns how long the volume was mounted until the checkpoint, in seconds.
    #[must_use]
    pub const fn elapsed_time(&self) -> u64 {
        self.elapsed_time
    }

    /// Returns whether Linux applies the node blocks after the checkpoint.
    pub(crate) const fn can_roll_forward(&self) -> bool {
        self.flags & (FLAG_UNMOUNTED | FLAG_DISABLED) == 0
    }

    /// The address of the first node block after the checkpoint.
    pub(crate) const fn next_warm_node(&self) -> u32 {
        self.next_warm_node
    }

    /// Whether a node block with this version was written after the checkpoint.
    pub(crate) fn is_newer_node(&self, version: u64) -> bool {
        if self.flags & FLAG_NO_CRC_RECOVERY != 0 {
            return self.version << 32 == version << 32;
        }
        let crc = if self.flags & FLAG_CRC_RECOVERY != 0 {
            u64::from(self.crc) << 32
        } else {
            0
        };
        self.version | crc == version
    }

    /// The number of blocks of the NAT, without the second copies.
    pub(crate) fn nat_blocks(&self) -> u32 {
        // At most half of the blocks of a volume, so this always fits.
        u32::try_from(self.nat_bitmap.len() * 8).unwrap_or(u32::MAX)
    }

    /// The address of the valid copy of a block of the NAT.
    pub(crate) fn nat_block(&self, superblock: &F2fsSuperblock, index: u32) -> Option<u32> {
        let byte = *self.nat_bitmap.get(index as usize / 8)?;
        let is_second = byte & (0x80 >> (index % 8)) != 0;
        let segment = (index >> LOG_BLOCKS_PER_SEGMENT) * 2 + u32::from(is_second);
        Some(
            superblock.nat_blkaddr
                + (segment << LOG_BLOCKS_PER_SEGMENT)
                + index % BLOCKS_PER_SEGMENT,
        )
    }

    /// Returns the newer address of a node, if the checkpoint has one.
    pub(crate) fn journaled_node(&self, node: u32) -> Option<NodeAddress> {
        let index = self
            .nat_journal
            .binary_search_by_key(&node, |(number, _)| *number)
            .ok()?;
        Some(self.nat_journal[index].1)
    }

    pub(crate) fn nat_journal(&self) -> &[(u32, NodeAddress)] {
        &self.nat_journal
    }
}

/// A checkpoint pack whose first and last blocks are valid.
struct Pack {
    index: u32,
    start: u32,
    blocks: u32,
    version: u64,
    /// The checkpoint and its additional blocks for the bitmaps.
    bytes: Vec<u8>,
}

impl Pack {
    fn read<R: ReadAt>(
        devices: &Devices<R>,
        superblock: &F2fsSuperblock,
        index: u32,
    ) -> Result<Self> {
        let start = superblock.cp_blkaddr + index * BLOCKS_PER_SEGMENT;
        let block_size = superblock.block_bytes();
        let mut block = try_zeroed(block_size)?;
        devices.read(start, 0, &mut block)?;
        let version = checked_version(&block)?;
        let blocks = le_u32(&block, 136);
        if !(3..=BLOCKS_PER_SEGMENT).contains(&blocks) {
            return Err(F2fsError::NoValidCheckpoint("its size is not possible"));
        }
        devices.read(start + blocks - 1, 0, &mut block)?;
        if checked_version(&block)? != version {
            return Err(F2fsError::NoValidCheckpoint("it is not complete"));
        }
        let mut bytes = try_zeroed(block_size * (1 + superblock.cp_payload as usize))?;
        devices.read(start, 0, &mut bytes)?;
        Ok(Self {
            index,
            start,
            blocks,
            version,
            bytes,
        })
    }

    fn load<R: ReadAt>(
        &self,
        devices: &Devices<R>,
        superblock: &F2fsSuperblock,
    ) -> Result<F2fsCheckpoint> {
        let bytes = &self.bytes;
        let segment = le_u32(bytes, 36 + 4 * WARM_NODE);
        let offset = u32::from(le_u16(bytes, 68 + 2 * WARM_NODE));
        if segment >= superblock.segment_count_main || offset > BLOCKS_PER_SEGMENT {
            return Err(F2fsError::NoValidCheckpoint("a segment does not exist"));
        }
        Ok(F2fsCheckpoint {
            version: self.version,
            flags: le_u32(bytes, 132),
            pack: self.index,
            user_block_count: le_u64(bytes, 8),
            valid_block_count: le_u64(bytes, 16),
            valid_node_count: le_u32(bytes, 144),
            valid_inode_count: le_u32(bytes, 148),
            elapsed_time: le_u64(bytes, 168),
            crc: le_u32(bytes, le_u32(bytes, 164) as usize),
            next_warm_node: superblock.main_blkaddr + (segment << LOG_BLOCKS_PER_SEGMENT) + offset,
            nat_bitmap: try_to_vec(self.nat_bitmap(superblock)?)?,
            nat_journal: self.nat_journal(devices, superblock)?,
        })
    }

    /// Returns the bits that select the valid copy of each block of the NAT.
    fn nat_bitmap(&self, superblock: &F2fsSuperblock) -> Result<&[u8]> {
        let sit_size = le_u32(&self.bytes, 156) as usize;
        let size = le_u32(&self.bytes, 160) as usize;
        let expected = (superblock.segment_count_nat / 2) << LOG_BLOCKS_PER_SEGMENT;
        if size != expected as usize / 8 {
            return Err(F2fsError::NoValidCheckpoint(
                "the NAT bitmap has another size",
            ));
        }
        let start = if le_u32(&self.bytes, 132) & FLAG_LARGE_NAT_BITMAP != 0 {
            // The checksum is between the fields and the bitmap.
            BITMAP_OFFSET + 4
        } else if superblock.cp_payload > 0 {
            // The other bitmap is in the additional blocks.
            BITMAP_OFFSET
        } else {
            BITMAP_OFFSET.saturating_add(sit_size)
        };
        self.bytes
            .get(start..)
            .and_then(|bytes| bytes.get(..size))
            .ok_or(F2fsError::NoValidCheckpoint("the NAT bitmap is too large"))
    }

    /// Reads the changes of the NAT from the summary of the segment for hot data.
    fn nat_journal<R: ReadAt>(
        &self,
        devices: &Devices<R>,
        superblock: &F2fsSuperblock,
    ) -> Result<Vec<(u32, NodeAddress)>> {
        let flags = le_u32(&self.bytes, 132);
        let summary_block = if superblock.has(feature::PACKED_SUMMARY) {
            4096
        } else {
            superblock.block_bytes()
        };
        let entries_size = summary_block / 8 * SUMMARY_SIZE;
        let mut journal = try_zeroed(summary_block - entries_size - SUMMARY_FOOTER_SIZE)?;
        let (from_start, skip) = if flags & FLAG_COMPACT_SUMMARY != 0 {
            (le_u32(&self.bytes, 140), 0)
        } else {
            let summaries = if flags & (FLAG_UNMOUNTED | FLAG_FAST_BOOT) != 0 {
                ALL_SEGMENTS
            } else {
                DATA_SEGMENTS
            };
            // The last block of the pack comes after the summaries.
            (self.blocks.wrapping_sub(summaries + 1), entries_size)
        };
        if !(1..self.blocks).contains(&from_start) {
            return Err(F2fsError::NoValidCheckpoint("it has no summaries"));
        }
        devices.read(self.start + from_start, skip as u64, &mut journal)?;

        let count = usize::from(le_u16(&journal, 0));
        let entries = journal[2..]
            .as_chunks::<JOURNAL_ENTRY_SIZE>()
            .0
            .get(..count)
            .ok_or(F2fsError::NoValidCheckpoint("the NAT journal is too long"))?;
        let mut nodes = Vec::new();
        for entry in entries {
            let address = NodeAddress::parse(&entry[4..]);
            try_push(&mut nodes, (le_u32(entry, 0), address))?;
        }
        nodes.sort_unstable_by_key(|(node, _)| *node);
        Ok(nodes)
    }
}

/// Checks the checksum of a checkpoint block, and returns its version.
fn checked_version(block: &[u8]) -> Result<u64> {
    let offset = le_u32(block, 164) as usize;
    let last = block.len() - 4;
    if !(BITMAP_OFFSET..=last).contains(&offset) {
        return Err(F2fsError::NoValidCheckpoint(
            "the checksum has no valid place",
        ));
    }
    let mut actual = checksum(&block[..offset]);
    if offset < last {
        actual = update(actual, &block[offset + 4..]);
    }
    if !is_checksum(actual, le_u32(block, offset)) {
        return Err(F2fsError::NoValidCheckpoint("the checksum is wrong"));
    }
    Ok(le_u64(block, 0))
}
