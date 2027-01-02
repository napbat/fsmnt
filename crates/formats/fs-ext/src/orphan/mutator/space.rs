//! Allocation of blocks and inodes.

use fsmnt_parser_core::bytes::le_u16;
use fsmnt_parser_core::memory::{try_push, try_zeroed};

use super::allocation::BG_INODE_UNINIT;
use super::metadata::{read_desc_u32_split, write_desc_u16, write_desc_u32_split};
use super::{
    BlockClass, GroupTally, Mutator, MutatorError, MutatorResult, allocation_units_per_group,
    mark_bitmap_bits,
};
use crate::block_group::allocation_units_in_group;
use crate::error::ExtError;
use crate::io::{Read, Seek};

/// The free units of a bitmap that a search found.
#[derive(Clone, Copy)]
struct FreeRun {
    start: u64,
    count: u64,
}

/// Finds a run of free units from `from` to `end`.
///
/// It returns the run at `from` if that unit is free, or the first run with
/// `want` units, or else the longest run.
fn find_run(
    is_used: impl Fn(u64) -> bool,
    byte_is_full: impl Fn(u64) -> bool,
    from: u64,
    end: u64,
    want: u64,
) -> Option<FreeRun> {
    let mut best: Option<FreeRun> = None;
    let mut unit = from;
    while unit < end {
        if unit.is_multiple_of(8) && byte_is_full(unit / 8) {
            unit += 8;
            continue;
        }
        if is_used(unit) {
            unit += 1;
            continue;
        }
        let start = unit;
        while unit < end && unit - start < want && !is_used(unit) {
            unit += 1;
        }
        let run = FreeRun {
            start,
            count: unit - start,
        };
        if run.count == want || start == from {
            return Some(run);
        }
        if best.is_none_or(|best| run.count > best.count) {
            best = Some(run);
        }
    }
    best
}

impl Mutator<'_> {
    /// Allocates up to `want` blocks in one run, at `goal` if it is free or
    /// after it, and below the block `limit`. Returns the first block and the
    /// count.
    ///
    /// On bigalloc, `want` is 1, and the block is the first one of a cluster.
    pub(crate) fn allocate_run<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        goal: u64,
        want: u32,
        limit: u64,
    ) -> MutatorResult<(u64, u32)> {
        let ratio = u64::from(self.ext.blocks_per_cluster).max(1);
        let per_group = allocation_units_per_group(self.ext, ratio)?;
        let first_block = u64::from(self.ext.first_data_block);
        let limit = limit.min(self.ext.blocks_count);
        if !(first_block..limit).contains(&goal) {
            return self.allocate_run_from(fs, 0, 0, want, limit);
        }
        let unit = (goal - first_block) / ratio;
        let group = u32::try_from(unit / per_group)
            .map_err(|_| ExtError::BlockOutOfRange { block: goal })?;
        self.allocate_run_from(fs, group, unit % per_group, want, limit)
    }

    /// Searches `group` from the unit `from`, then the other groups, and then
    /// the start of `group`.
    fn allocate_run_from<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
        from: u64,
        want: u32,
        limit: u64,
    ) -> MutatorResult<(u64, u32)> {
        let groups = self.ext.group_count;
        for step in 0..=groups {
            let current =
                u32::try_from((u64::from(group) + u64::from(step)) % u64::from(groups.max(1)))
                    .map_err(|_| ExtError::DiskFull)?;
            let from = if step == 0 { from } else { 0 };
            if let Some(run) = self.allocate_in_group(fs, current, from, want, limit)? {
                return Ok(run);
            }
        }
        Err(MutatorError::Ext(ExtError::DiskFull))
    }

    fn allocate_in_group<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
        from: u64,
        want: u32,
        limit: u64,
    ) -> MutatorResult<Option<(u64, u32)>> {
        let ratio = u64::from(self.ext.blocks_per_cluster).max(1);
        let first_block = u64::from(self.ext.first_data_block)
            + u64::from(group) * allocation_units_per_group(self.ext, ratio)? * ratio;
        let in_limit = limit.saturating_sub(first_block).div_ceil(ratio);
        let end = allocation_units_in_group(self.ext, group).min(in_limit);
        let Some(descriptor) = self.groups.get(group as usize) else {
            return Ok(None);
        };
        if end == 0 || (self.live.is_some() && descriptor.free_blocks_count == 0) {
            return Ok(None);
        }
        let bitmap_block = descriptor.block_bitmap;
        self.ensure_block_group_initialized(fs, group)?;

        let (mut bitmap, _) = self.current_block_bytes(fs, bitmap_block)?;
        if let Some(live) = &self.live {
            if let Some(busy) = live.busy.get(&group) {
                bitmap
                    .iter_mut()
                    .zip(busy)
                    .for_each(|(used, old)| *used |= old);
            }
            // A writer has no clusters.
            for &(start, count) in live.held.iter().copied().flatten() {
                let from = start.max(first_block);
                let to = (start + count).min(first_block + end);
                if from < to {
                    mark_bitmap_bits(&mut bitmap, from - first_block, to - from, true)?;
                }
            }
        }
        // A bitmap that is too short for its group has no free units.
        let byte = |index: u64| {
            usize::try_from(index)
                .ok()
                .and_then(|index| bitmap.get(index).copied())
                .unwrap_or(u8::MAX)
        };
        let run = find_run(
            |unit| byte(unit / 8) & (1 << (unit % 8)) != 0,
            |index| byte(index) == u8::MAX,
            from,
            end,
            u64::from(want).max(1),
        );
        let Some(run) = run else {
            return Ok(None);
        };
        let block = first_block + run.start * ratio;
        let count = u32::try_from(run.count).map_err(|_| ExtError::BlockOutOfRange { block })?;
        if let Some(live) = &self.live {
            live.system.check(block, run.count)?;
        }
        self.mark_block_range_allocated(fs, block, count)?;
        if let Some(live) = &mut self.live {
            try_push(&mut live.fresh, block..block + run.count)?;
        }
        Ok(Some((block, count)))
    }

    /// Allocates an inode, in the group `near` if it has a free one.
    pub(crate) fn allocate_inode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        near: u32,
        is_directory: bool,
    ) -> MutatorResult<u32> {
        let groups = self.ext.group_count;
        for step in 0..groups {
            let group = u32::try_from((u64::from(near) + u64::from(step)) % u64::from(groups))
                .map_err(|_| ExtError::NoFreeInodes)?;
            if self.groups[group as usize].free_inodes_count == 0 {
                continue;
            }
            if let Some(inode) = self.allocate_inode_in_group(fs, group, is_directory)? {
                return Ok(inode);
            }
        }
        Err(MutatorError::Ext(ExtError::NoFreeInodes))
    }

    fn allocate_inode_in_group<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
        is_directory: bool,
    ) -> MutatorResult<Option<u32>> {
        let descriptor = &self.groups[group as usize];
        let (bitmap_block, unused) = (descriptor.inode_bitmap, descriptor.itable_unused);
        let has_checksums = self.ext.has_metadata_csum() || self.ext.has_gdt_csum();
        let is_new = has_checksums && descriptor.flags & BG_INODE_UNINIT != 0;
        let per_group = self.ext.inodes_per_group;
        let first_inode = group * per_group + 1;
        let end = (self.ext.inodes_count + 1)
            .saturating_sub(first_inode)
            .min(per_group);
        let from = self.ext.first_inode.saturating_sub(first_inode);

        if is_new {
            self.make_inode_bitmap(group)?;
        }
        let (bitmap, _) = self.current_block_bytes(fs, bitmap_block)?;
        let free = (from..end).find(|index| {
            let byte = bitmap.get((index / 8) as usize).copied().unwrap_or(u8::MAX);
            byte & (1 << (index % 8)) == 0
        });
        let Some(index) = free else {
            return Ok(None);
        };
        let inode = first_inode + index;
        let was_used = !has_checksums || (!is_new && index < per_group.saturating_sub(unused));
        if was_used {
            let bytes = self.current_inode_bytes(fs, inode)?;
            if self.ext.parse_inode(inode, &bytes)?.is_in_use() {
                return Err(MutatorError::Ext(ExtError::InvalidGroupDescriptor {
                    group,
                    reason: "its inode bitmap has an inode in use as free",
                }));
            }
        }
        self.mark_inode_used(fs, inode, is_directory)?;
        Ok(Some(inode))
    }

    /// Writes the inode bitmap of a group that has none yet.
    fn make_inode_bitmap(&mut self, group: u32) -> MutatorResult<()> {
        let per_group = u64::from(self.ext.inodes_per_group);
        let mut bitmap = try_zeroed(self.ext.block_size as usize)?.into_boxed_slice();
        let bits = bitmap.len() as u64 * 8;
        let padding = bits - per_group.min(bits);
        mark_bitmap_bits(&mut bitmap, per_group, padding, true)?;
        let block = self.groups[group as usize].inode_bitmap;
        self.insert_block(block, BlockClass::InodeBitmap { group }, bitmap)
    }

    /// The flags of a group with all changes.
    pub(super) fn group_flags<T: Read + Seek>(&self, fs: &mut T, group: u32) -> MutatorResult<u16> {
        let (block, offset, _) = self.group_desc_slot(group)?;
        let (bytes, _) = self.current_block_bytes(fs, block)?;
        Ok(le_u16(&bytes, offset + 0x12))
    }

    /// Marks an inode as used in the bitmap of its group. It does nothing if it
    /// is used already.
    pub(crate) fn mark_inode_used<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        is_directory: bool,
    ) -> MutatorResult<()> {
        if inode == 0 || inode > self.ext.inodes_count {
            return Err(MutatorError::Ext(ExtError::InodeOutOfRange { inode }));
        }
        let group = self.group_of_inode(inode);
        let per_group = self.ext.inodes_per_group;
        let index = (inode - 1) % per_group;
        let bitmap_block = self.groups[group as usize].inode_bitmap;
        let has_checksums = self.ext.has_metadata_csum() || self.ext.has_gdt_csum();
        let is_new = has_checksums && self.group_flags(fs, group)? & BG_INODE_UNINIT != 0;
        let class = BlockClass::InodeBitmap { group };
        if is_new && !self.blocks.contains_key(&bitmap_block) {
            self.make_inode_bitmap(group)?;
        }
        let scratch = self.seed_block(fs, bitmap_block, class)?;
        if scratch.content[(index / 8) as usize] & (1 << (index % 8)) != 0 {
            return Ok(());
        }
        mark_bitmap_bits(&mut scratch.content, index.into(), 1, true)?;
        let tally = self
            .group_tallies
            .get_or_insert_with(group, GroupTally::default)?;
        tally.inodes_allocated += 1;
        tally.dirs_allocated += u32::from(is_directory);
        self.total_inodes_allocated += 1;
        if has_checksums {
            // The inode table of the group needs its bits in the block bitmap.
            self.ensure_block_group_initialized(fs, group)?;
            self.patch_group_descriptor(fs, group, |bytes| {
                let flags = le_u16(bytes, 0x12) & !BG_INODE_UNINIT;
                write_desc_u16(bytes, 0x12, flags);
                let high = (bytes.len() >= 64).then_some(0x32);
                let old = if is_new {
                    per_group
                } else {
                    read_desc_u32_split(bytes, 0x1C, high)
                };
                let unused = old.min(per_group - index - 1);
                write_desc_u32_split(bytes, 0x1C, high, unused);
            })?;
        }
        Ok(())
    }

    /// Changes the descriptor of a group. Its checksum follows at the end.
    pub(super) fn patch_group_descriptor<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
        change: impl FnOnce(&mut [u8]),
    ) -> MutatorResult<()> {
        let (block, offset, size) = self.group_desc_slot(group)?;
        let desc_block_nr = group / self.ext.gdt_layout.desc_per_block();
        let scratch = self.seed_block(fs, block, BlockClass::GroupDescriptor { desc_block_nr })?;
        change(&mut scratch.content[offset..offset + size]);
        Ok(())
    }

    /// Checks a free of `count` blocks from `block`, and keeps the blocks in
    /// use for the rest of the change. A replay does not need this.
    pub(super) fn note_free<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
        block: u64,
        count: u64,
    ) -> MutatorResult<()> {
        let Some(live) = &self.live else {
            return Ok(());
        };
        live.system.check(block, count)?;
        let old = if live.busy.contains_key(&group) {
            None
        } else {
            let bitmap = self.groups[group as usize].block_bitmap;
            Some(self.current_block_bytes(fs, bitmap)?.0)
        };
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        if let Some(old) = old {
            live.busy.insert(group, old)?;
        }
        match live.freed.last_mut() {
            Some((start, length)) if *start + *length == block => *length += count,
            _ => try_push(&mut live.freed, (block, count))?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::find_run;

    fn search(bits: &str, from: u64, want: u64) -> Option<(u64, u64)> {
        let used: Vec<bool> = bits.bytes().map(|bit| bit == b'1').collect();
        let get = |unit: u64| used[usize::try_from(unit).expect("a small bitmap")];
        let full = |byte: u64| (byte * 8..byte * 8 + 8).all(|unit| unit < 16 && get(unit));
        find_run(get, full, from, used.len() as u64, want).map(|run| (run.start, run.count))
    }

    #[test]
    fn a_run_comes_from_the_goal_then_the_first_fit_then_the_longest() {
        let bits = "1111111101001000";
        assert_eq!(search(bits, 0, 2), Some((10, 2)));
        assert_eq!(search(bits, 0, 8), Some((13, 3)));
        assert_eq!(search(bits, 8, 8), Some((8, 1)));
        assert_eq!(search("1111111111111111", 0, 1), None);
    }
}
