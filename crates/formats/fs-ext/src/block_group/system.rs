//! The blocks that the filesystem uses for itself.

use fsmnt_parser_core::memory::try_push;

use crate::sorted_map::SortedSet;
use alloc::vec::Vec;

use super::{group_first_block_for_layout, group_has_super, reserve_gdt_blocks_resident_in_group};
use crate::error::{ExtError, Result};
use crate::ext::Ext;

/// The blocks of the superblocks, the descriptors, the bitmaps, the inode
/// tables and the journal.
///
/// A damaged bitmap or a damaged file can lead to one of them. A writer must
/// not store data there, and must not free it.
#[derive(Debug)]
pub(crate) struct SystemBlocks {
    /// Sorted ranges that do not touch each other. The end is exclusive.
    ranges: Vec<(u64, u64)>,
}

impl SystemBlocks {
    /// Collects the blocks of all groups, and adds the ranges in `others`.
    ///
    /// Two structures in one block are an error.
    pub(crate) fn new(ext: &Ext, others: impl IntoIterator<Item = (u64, u64)>) -> Result<Self> {
        let table_bytes = u64::from(ext.inodes_per_group) * u64::from(ext.inode_size);
        let table_blocks = table_bytes.div_ceil(u64::from(ext.block_size));
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for (group, descriptor) in (0_u32..).zip(&ext.group_descs) {
            if group_has_super(ext, group) {
                let first = group_first_block_for_layout(&ext.gdt_layout, group);
                try_push(&mut ranges, (first, first + 1))?;
            }
            let mut descriptors = SortedSet::new();
            reserve_gdt_blocks_resident_in_group(&ext.gdt_layout, group, &mut descriptors)?;
            for block in descriptors {
                match ranges.last_mut() {
                    Some((_, end)) if *end == block => *end += 1,
                    _ => try_push(&mut ranges, (block, block + 1))?,
                }
            }
            for (start, count) in [
                (descriptor.block_bitmap, 1),
                (descriptor.inode_bitmap, 1),
                (descriptor.inode_table, table_blocks),
            ] {
                let end = start
                    .checked_add(count)
                    .filter(|&end| end <= ext.blocks_count && start >= ext.first_data_block.into())
                    .ok_or(ExtError::InvalidGroupDescriptor {
                        group,
                        reason: "a bitmap or the inode table is outside the volume",
                    })?;
                try_push(&mut ranges, (start, end))?;
            }
        }
        for other in others {
            try_push(&mut ranges, other)?;
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some((_, last)) if start < *last => {
                    return Err(ExtError::SystemBlock { block: start });
                }
                Some((_, last)) if start == *last => *last = end,
                _ => try_push(&mut merged, (start, end))?,
            }
        }
        Ok(Self { ranges: merged })
    }

    /// Returns the first system block in a range.
    pub(crate) fn first_in(&self, start: u64, count: u64) -> Option<u64> {
        let index = self.ranges.partition_point(|&(_, end)| end <= start);
        let &(first, _) = self.ranges.get(index)?;
        (first < start.saturating_add(count)).then(|| first.max(start))
    }

    /// Returns an error if the range has a system block.
    pub(crate) fn check(&self, start: u64, count: u64) -> Result<()> {
        match self.first_in(start, count) {
            Some(block) => Err(ExtError::SystemBlock { block }),
            None => Ok(()),
        }
    }
}
