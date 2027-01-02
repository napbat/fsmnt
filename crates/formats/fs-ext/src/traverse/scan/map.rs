//! Finds the blocks of a directory on the disk.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_push, try_zeroed};
use zerocopy::FromBytes;

use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::extent::{
    RawExtent, RawExtentIndex, decode_extent, index_child_block, parse_header, read_child_node,
};
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek, SeekFrom};

/// The length of an extent header and of each entry after it.
const EXTENT_RECORD: usize = 12;
/// `EXT4_MAX_EXTENT_DEPTH`.
const MAX_EXTENT_DEPTH: u16 = 5;
/// The pointers in the inode that refer to the data.
const DIRECT_POINTERS: usize = 12;

/// Blocks of one directory that are together on the disk.
pub(super) struct Run {
    pub(super) physical: u64,
    /// The index of the directory in the scan.
    pub(super) directory: usize,
    pub(super) logical: u32,
    pub(super) length: u32,
}

/// Collects the blocks of all directories.
pub(super) struct Mapper {
    runs: Vec<Run>,
    /// The number of blocks that directories can still have. Damaged
    /// directories can name the same blocks again and again.
    budget: u64,
}

/// The directory whose blocks a [`Mapper`] looks for.
struct Target {
    directory: usize,
    inode: u32,
    generation: u32,
    /// The next block of the content.
    next: u32,
    /// The number of blocks of the content.
    end: u32,
    /// Whether a part has no blocks. The kernel also skips such a part.
    has_hole: bool,
}

impl Target {
    /// Notes that the content before the block `logical` is missing.
    fn skip_to(&mut self, logical: u32) {
        let next = logical.min(self.end);
        self.has_hole |= next > self.next;
        self.next = self.next.max(next);
    }
}

impl Mapper {
    pub(super) fn new(budget: u64) -> Self {
        Self {
            runs: Vec::new(),
            budget,
        }
    }

    /// Whether the inode does not have all addresses itself.
    pub(super) fn needs_reads(inode: &ExtInode<'_>) -> bool {
        let root = inode.i_block();
        if inode.flags().contains(InodeFlags::EXTENTS_FL) {
            // `add` reports a damaged root.
            parse_header(&root, inode.inode_number()).is_ok_and(|header| header.eh_depth.get() > 0)
        } else {
            (DIRECT_POINTERS..root.len() / 4).any(|index| le_u32(&root, index * 4) != 0)
        }
    }

    /// Adds the blocks of `inode`, which has the index `directory`.
    ///
    /// # Errors
    ///
    /// Returns an error if a part of the directory has no blocks. The blocks
    /// that were found before count.
    pub(super) fn add<T: Read + Seek>(
        &mut self,
        ext: &Ext,
        fs: &mut T,
        inode: &ExtInode<'_>,
        directory: usize,
    ) -> Result<()> {
        let blocks = inode.size().div_ceil(u64::from(ext.block_size));
        let mut target = Target {
            directory,
            inode: inode.inode_number(),
            generation: inode.generation(),
            next: 0,
            end: u32::try_from(blocks).map_err(|_| ExtError::InvalidInode {
                inode: inode.inode_number(),
                reason: "directory is larger than 2^32 blocks",
            })?,
            has_hole: false,
        };
        let root = inode.i_block();
        if inode.flags().contains(InodeFlags::EXTENTS_FL) {
            self.add_extents(ext, fs, &mut target, &root)?;
        } else {
            self.add_pointers(ext, fs, &mut target, &root[..DIRECT_POINTERS * 4], 0)?;
            for (levels, pointer) in (1..).zip(root[DIRECT_POINTERS * 4..].as_chunks::<4>().0) {
                self.add_pointers(ext, fs, &mut target, pointer, levels)?;
            }
        }
        target.skip_to(target.end);
        if target.has_hole {
            return Err(ExtError::InvalidInode {
                inode: target.inode,
                reason: "directory has a part without a block",
            });
        }
        Ok(())
    }

    /// Returns all blocks, in the order of the disk.
    pub(super) fn into_runs(mut self) -> Vec<Run> {
        self.runs.sort_unstable_by_key(|run| run.physical);
        self.runs
    }

    /// Takes `blocks` from the budget.
    fn spend(&mut self, blocks: u32, target: &Target) -> Result<()> {
        self.budget = self
            .budget
            .checked_sub(u64::from(blocks))
            .ok_or(ExtError::InvalidInode {
                inode: target.inode,
                reason: "the directories have more blocks than the volume",
            })?;
        Ok(())
    }

    /// Adds the next blocks of the content.
    fn push(&mut self, ext: &Ext, target: &mut Target, physical: u64, length: u32) -> Result<()> {
        let length = length.min(target.end - target.next);
        if length == 0 {
            return Ok(());
        }
        if physical
            .checked_add(u64::from(length))
            .is_none_or(|end| end > ext.blocks_count)
        {
            return Err(ExtError::BlockOutOfRange { block: physical });
        }
        self.spend(length, target)?;
        let logical = target.next;
        target.next += length;
        if let Some(last) = self.runs.last_mut()
            && last.directory == target.directory
            && last.physical + u64::from(last.length) == physical
            && last.logical + last.length == logical
        {
            last.length += length;
            return Ok(());
        }
        let run = Run {
            physical,
            directory: target.directory,
            logical,
            length,
        };
        try_push(&mut self.runs, run)?;
        Ok(())
    }

    /// Adds the blocks of an extent tree. [`read_child_node`] makes sure that
    /// the depth decreases.
    fn add_extents<T: Read + Seek>(
        &mut self,
        ext: &Ext,
        fs: &mut T,
        target: &mut Target,
        node: &[u8],
    ) -> Result<()> {
        let header = parse_header(node, target.inode)?;
        let depth = header.eh_depth.get();
        if depth > MAX_EXTENT_DEPTH {
            return Err(ExtError::InvalidExtentHeader {
                inode: target.inode,
            });
        }
        let records = node[EXTENT_RECORD..]
            .as_chunks::<EXTENT_RECORD>()
            .0
            .iter()
            .take(usize::from(header.eh_entries.get()));
        for record in records {
            if target.next == target.end {
                break;
            }
            let damaged = || ExtError::InvalidExtentHeader {
                inode: target.inode,
            };
            if depth > 0 {
                let index = RawExtentIndex::ref_from_bytes(record).map_err(|_| damaged())?;
                self.spend(1, target)?;
                let child = read_child_node(
                    ext,
                    fs,
                    target.inode,
                    target.generation,
                    index_child_block(index),
                    depth,
                )?;
                self.add_extents(ext, fs, target, &child)?;
                continue;
            }
            let extent = decode_extent(RawExtent::ref_from_bytes(record).map_err(|_| damaged())?);
            if extent.logical_block < target.next {
                return Err(damaged());
            }
            target.skip_to(extent.logical_block);
            if extent.uninitialized {
                target.skip_to(extent.logical_block.saturating_add(extent.len));
            } else {
                self.push(ext, target, extent.physical_block, extent.len)?;
            }
        }
        Ok(())
    }

    /// Adds the blocks of a list of pointers of a block map. Between each
    /// pointer and the data are `levels` blocks of pointers.
    fn add_pointers<T: Read + Seek>(
        &mut self,
        ext: &Ext,
        fs: &mut T,
        target: &mut Target,
        pointers: &[u8],
        levels: u8,
    ) -> Result<()> {
        for pointer in pointers.as_chunks::<4>().0 {
            if target.next == target.end {
                break;
            }
            let block = u64::from(le_u32(pointer, 0));
            if block == 0 {
                let missing = (ext.block_size / 4).saturating_pow(u32::from(levels));
                target.skip_to(target.next.saturating_add(missing));
                continue;
            }
            let Some(below) = levels.checked_sub(1) else {
                self.push(ext, target, block, 1)?;
                continue;
            };
            if block >= ext.blocks_count {
                return Err(ExtError::BlockOutOfRange { block });
            }
            self.spend(1, target)?;
            let mut list = try_zeroed(ext.block_size as usize)?;
            fs.seek(SeekFrom::Start(block * u64::from(ext.block_size)))?;
            fs.read_exact(&mut list)?;
            self.add_pointers(ext, fs, target, &list, below)?;
        }
        Ok(())
    }
}
