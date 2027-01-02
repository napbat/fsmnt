//! The part of the mutator that only a writer needs: the order of the writes,
//! and the blocks that the change must not use again.

use crate::sorted_map::{SortedMap, SortedSet};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::{try_collect, try_push, try_to_vec};

use super::metadata::recompute_block_checksums;
use super::{BlockClass, Mutator, MutatorResult};
use crate::block_group::{GroupDescriptor, SystemBlocks, parse_group_descriptor};
use crate::ext::Ext;
use crate::io::{Read, Seek};

/// Blocks with their new content. The write order of two blocks of one stage
/// is the order in the list.
pub(crate) type Stage = Vec<(u64, Box<[u8]>)>;

#[derive(Debug)]
pub(super) struct Live<'a> {
    pub(super) system: &'a SystemBlocks,
    /// Blocks that are free in the bitmaps, but that this change cannot have.
    pub(super) held: [&'a [(u64, u64)]; 3],
    /// The block bitmaps before the first free of this change, by group. The
    /// old metadata still uses the freed blocks until the change is on the
    /// disk, so this change must not store data in them.
    pub(super) busy: SortedMap<u32, Box<[u8]>>,
    /// The freed blocks: the first one and the count.
    pub(super) freed: Vec<(u64, u64)>,
    /// The blocks that no metadata on the disk refers to.
    pub(super) fresh: Vec<Range<u64>>,
    order: Option<Order>,
}

/// The state of a mounted volume before a change.
#[derive(Clone, Copy)]
pub(crate) struct Volume<'a> {
    pub(crate) ext: &'a Ext,
    /// The content of the block that has the superblock.
    pub(crate) superblock: &'a [u8],
    pub(crate) groups: &'a [GroupDescriptor],
    /// Blocks that a change must not allocate or free.
    pub(crate) system: &'a SystemBlocks,
    /// Blocks that a change must not allocate: the ones that wait for their
    /// data, and the freed ones that a crash can give back to their file.
    pub(crate) held: [&'a [(u64, u64)]; 3],
}

/// The order of the writes of a volume without a journal.
#[derive(Debug, Default)]
struct Order {
    /// The blocks that changed since the last barrier.
    dirty: SortedSet<u64>,
    stages: Vec<Stage>,
}

impl Live<'_> {
    pub(super) fn touch(&mut self, block: u64) -> MutatorResult<()> {
        if let Some(order) = &mut self.order {
            order.dirty.insert(block)?;
        }
        Ok(())
    }
}

/// The result of a change.
#[derive(Debug)]
pub(crate) struct Sealed {
    /// The changed blocks without the superblock. A volume with a journal has
    /// one stage.
    pub(crate) stages: Vec<Stage>,
    /// The first stage only marks new blocks and inodes as used.
    pub(crate) starts_with_marks: bool,
    /// The new content of the block with the superblock.
    pub(crate) superblock: Option<Box<[u8]>>,
    /// The new descriptors.
    pub(crate) groups: Vec<(u32, GroupDescriptor)>,
    /// The inodes that changed.
    pub(crate) inodes: Vec<u32>,
    /// The freed blocks: the first one and the count.
    pub(crate) freed: Vec<(u64, u64)>,
}

impl<'a> Mutator<'a> {
    /// Creates a mutator for a mounted volume.
    ///
    /// With `ordered`, it keeps the order of the changes for a volume without a
    /// journal.
    pub(crate) fn live(volume: Volume<'a>, ordered: bool) -> MutatorResult<Self> {
        let mut mutator = Self::new(volume.ext, volume.superblock)?;
        mutator.groups = volume.groups;
        mutator.live = Some(Live {
            system: volume.system,
            held: volume.held,
            busy: SortedMap::new(),
            freed: Vec::new(),
            fresh: Vec::new(),
            order: ordered.then(Order::default),
        });
        Ok(mutator)
    }

    /// Makes sure that the changes so far are on the disk before the next
    /// ones. It does nothing if the volume has a journal.
    pub(crate) fn barrier(&mut self) -> MutatorResult<()> {
        let Some(live) = &mut self.live else {
            return Ok(());
        };
        let Some(order) = &mut live.order else {
            return Ok(());
        };
        if order.dirty.is_empty() {
            return Ok(());
        }
        recompute_block_checksums(self.ext, &mut self.blocks)?;
        let ranked = order.dirty.iter().filter_map(|&block| {
            let rank = match self.blocks.get(&block)?.class {
                BlockClass::BlockBitmap { .. }
                | BlockClass::InodeBitmap { .. }
                | BlockClass::GroupDescriptor { .. } => return None,
                // Nothing refers to a new block before the other writes.
                _ if live.fresh.iter().any(|run| run.contains(&block)) => 0,
                BlockClass::InodeTable { .. } => 2,
                BlockClass::DirectoryBlock { .. } => 3,
                BlockClass::FileData => 4,
                _ => 1,
            };
            Some((rank, block))
        });
        let mut blocks = try_collect(ranked)?;
        blocks.sort_unstable();
        live.fresh.clear();
        let mut stage = Stage::new();
        stage.try_reserve_exact(blocks.len())?;
        for (_, block) in blocks {
            let content = try_to_vec(&self.blocks[&block].content)?;
            stage.push((block, content.into_boxed_slice()));
        }
        if !stage.is_empty() {
            try_push(&mut order.stages, stage)?;
        }
        order.dirty.clear();
        Ok(())
    }

    /// Ends the change: sets all counts and checksums, and returns the blocks.
    pub(crate) fn seal<T: Read + Seek>(mut self, fs: &mut T) -> MutatorResult<Sealed> {
        self.barrier()?;
        let dirty_groups = self.settle(fs)?;
        let mut groups = Vec::new();
        groups.try_reserve_exact(dirty_groups.len())?;
        for group in dirty_groups {
            let (block, offset, size) = self.group_desc_slot(group)?;
            let bytes = &self.blocks[&block].content[offset..offset + size];
            let descriptor =
                parse_group_descriptor(group, bytes, self.ext.is_64bit, self.ext.checksum_seed())?;
            groups.push((group, descriptor));
        }
        let mut inodes = Vec::new();
        for scratch in self.blocks.values() {
            inodes.try_reserve(scratch.mutated_inodes.len())?;
            inodes.extend(scratch.mutated_inodes.iter().copied());
        }
        let superblock = self.sb_dirty.then_some(self.sb_host_scratch);
        let (order, busy, freed) = match self.live {
            Some(live) => (live.order, live.busy, live.freed),
            None => (None, SortedMap::new(), Vec::new()),
        };
        let mut starts_with_marks = false;
        let stages = match order {
            None => {
                let blocks = self
                    .blocks
                    .into_iter()
                    .map(|(block, scratch)| (block, scratch.content));
                let mut stages = Vec::new();
                try_push(&mut stages, try_collect(blocks)?)?;
                stages
            }
            Some(order) => {
                // New blocks are in use before anything refers to them, and
                // old blocks are in use until nothing refers to them.
                let (mut first, mut last) = (Stage::new(), Stage::new());
                for (block, scratch) in self.blocks {
                    match scratch.class {
                        BlockClass::BlockBitmap { group } => {
                            if let Some(old) = busy.get(&group) {
                                let mut both = try_to_vec(&scratch.content)?;
                                both.iter_mut().zip(old).for_each(|(new, old)| *new |= old);
                                try_push(&mut first, (block, both.into_boxed_slice()))?;
                                try_push(&mut last, (block, scratch.content))?;
                            } else {
                                try_push(&mut first, (block, scratch.content))?;
                            }
                        }
                        BlockClass::InodeBitmap { group } => {
                            let freed = self
                                .group_tallies
                                .get(&group)
                                .is_some_and(|tally| tally.inodes_freed > 0);
                            let stage = if freed { &mut last } else { &mut first };
                            try_push(stage, (block, scratch.content))?;
                        }
                        BlockClass::GroupDescriptor { .. } => {
                            try_push(&mut first, (block, scratch.content))?;
                        }
                        _ => {}
                    }
                }
                let mut stages = Vec::new();
                stages.try_reserve_exact(order.stages.len() + 2)?;
                starts_with_marks = !first.is_empty();
                stages.push(first);
                stages.extend(order.stages);
                stages.push(last);
                stages.retain(|stage| !stage.is_empty());
                stages
            }
        };
        Ok(Sealed {
            stages,
            starts_with_marks,
            superblock,
            groups,
            inodes,
            freed,
        })
    }
}
