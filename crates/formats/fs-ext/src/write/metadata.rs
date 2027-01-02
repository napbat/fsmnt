//! The metadata of a volume that is open for changes.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{Shared, try_push, try_to_vec};
use spin::Once;

use super::data::Segment;
use super::journal::Shape;
use super::superblock;
use crate::block_group::{GroupDescriptor, SystemBlocks};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::feature_flags::IncompatFeatures;
use crate::journal::{OverlayReader, OverlaySource};
use crate::orphan::mutator::{Sealed, Volume};
use crate::sorted_map::{SortedMap, SortedSet};
use crate::time::ExtTimestamp;

/// A reader of the volume with all finished operations.
pub(super) type View<'r, 'm, T> = OverlayReader<'r, 'm, T, Metadata>;

/// The changed blocks of finished operations, for one transaction of the
/// journal.
#[derive(Debug, Default)]
pub(super) struct Transaction {
    /// It grows by one with each transaction of the writer.
    pub(super) number: u64,
    pub(super) blocks: SortedMap<u64, Box<[u8]>>,
    /// The freed blocks: the first one and the count.
    pub(super) freed: Vec<(u64, u64)>,
    /// The time of the last operation.
    pub(super) time: ExtTimestamp,
    /// Whether the superblock changed. Its block is not in `blocks` before the
    /// commit.
    has_superblock: bool,
}

/// The transaction of a commit, which the commit and the metadata share. The cell
/// has always a value. It is there to get the memory before the transaction ends.
pub(super) type Committing = Shared<Once<Transaction>>;

/// Everything that the lock of the metadata protects.
#[derive(Debug)]
pub(super) struct Metadata {
    /// The content of the block that has the superblock.
    pub(super) superblock: Box<[u8]>,
    /// The block of the superblock, and its offset there.
    host: (u64, usize),
    block_size: u32,
    pub(super) groups: Vec<GroupDescriptor>,
    /// The transaction that gets the next operations. A volume without a
    /// journal does not use it.
    pub(super) running: Transaction,
    /// The transaction that goes to the journal at this moment. The disk does
    /// not have its blocks in their places yet.
    pub(super) committing: Option<Committing>,
    /// Blocks that wait for their data, before a file has them.
    pub(super) reserved: Vec<(u64, u64)>,
    /// The blocks that a replay of the journal would write.
    pub(super) logged: SortedSet<u64>,
    /// The inodes on the list of orphans, the newest one first.
    pub(super) orphans: Vec<u32>,
    /// Whether the superblock states that the volume is in use.
    pub(super) active: bool,
    /// Whether a write of metadata failed.
    pub(super) stopped: bool,
    /// How many logical blocks one operation frees.
    pub(super) cut_blocks: u32,
    /// How many blocks the running transaction has at most before its commit.
    pub(super) most_blocks: usize,
    shape: Option<Shape>,
}

impl OverlaySource for Metadata {
    fn block_size(&self) -> u32 {
        self.block_size
    }

    fn sb_host_block(&self) -> u64 {
        self.host.0
    }

    fn sb_host_block_content(&self) -> &[u8] {
        &self.superblock
    }

    fn overlay_block(&self, block: u64) -> Option<&[u8]> {
        let running = self.running.blocks.get(&block);
        let committing = || self.committing()?.blocks.get(&block);
        running.or_else(committing).map(|content| &**content)
    }
}

impl Metadata {
    pub(super) fn new(ext: &Ext, superblock: Box<[u8]>, shape: Option<Shape>) -> Result<Self> {
        let mut metadata = Self {
            superblock,
            host: ext.superblock_host(),
            block_size: ext.block_size(),
            groups: try_to_vec(&ext.group_descs)?,
            running: Transaction {
                number: 1,
                ..Transaction::default()
            },
            committing: None,
            reserved: Vec::new(),
            logged: SortedSet::new(),
            orphans: Vec::new(),
            active: false,
            stopped: false,
            cut_blocks: super::CUT_BLOCKS,
            most_blocks: super::TRANSACTION_BLOCKS,
            shape,
        };
        metadata.count_free(ext.is_64bit());
        Ok(metadata)
    }

    /// Takes the free counts of the superblock from the groups. The kernel
    /// does this too, because it writes the ones of the superblock rarely.
    fn count_free(&mut self, is_64bit: bool) {
        let blocks = self.free_blocks().to_le_bytes();
        let inodes = u32::try_from(self.free_inodes()).unwrap_or(u32::MAX);
        let bytes = self.superblock_mut();
        bytes[superblock::FREE_BLOCKS..][..4].copy_from_slice(&blocks[..4]);
        if is_64bit {
            bytes[superblock::FREE_BLOCKS_HIGH..][..4].copy_from_slice(&blocks[4..]);
        }
        bytes[superblock::FREE_INODES..][..4].copy_from_slice(&inodes.to_le_bytes());
    }

    /// The transaction that goes to the journal at this moment.
    fn committing(&self) -> Option<&Transaction> {
        self.committing.as_ref()?.get()
    }

    pub(super) fn free_blocks(&self) -> u64 {
        self.groups
            .iter()
            .map(|group| u64::from(group.free_blocks_count))
            .sum()
    }

    pub(super) fn free_inodes(&self) -> u64 {
        self.groups
            .iter()
            .map(|group| u64::from(group.free_inodes_count))
            .sum()
    }

    pub(super) fn check_running(&self) -> Result<()> {
        if self.stopped {
            return Err(ExtError::WriterStopped);
        }
        Ok(())
    }

    pub(super) fn superblock_u32(&self, field: usize) -> u32 {
        le_u32(&self.superblock, self.host.1 + field)
    }

    pub(super) fn superblock_mut(&mut self) -> &mut [u8] {
        &mut self.superblock[self.host.1..][..superblock::SIZE]
    }

    /// The superblock, and its place on the volume in bytes.
    pub(super) fn superblock(&self) -> (u64, &[u8]) {
        let place = self.host.0 * u64::from(self.block_size) + self.host.1 as u64;
        (place, &self.superblock[self.host.1..][..superblock::SIZE])
    }

    /// States in the superblock whether the journal has transactions.
    pub(super) fn set_recover(&mut self, needed: bool) {
        let flag = IncompatFeatures::RECOVER.bits();
        let old = self.superblock_u32(superblock::INCOMPAT);
        let features = if needed { old | flag } else { old & !flag };
        self.superblock_mut()[superblock::INCOMPAT..][..4].copy_from_slice(&features.to_le_bytes());
    }

    /// Changes only the flag for a closed volume.
    pub(super) fn set_closed(&mut self, closed: bool) {
        let bytes = self.superblock_mut();
        let state = le_u16(bytes, superblock::STATE) & !super::STATE_VALID;
        let state = state | if closed { super::STATE_VALID } else { 0 };
        bytes[superblock::STATE..][..2].copy_from_slice(&state.to_le_bytes());
    }

    /// The state for a change. It has the blocks that the change cannot use.
    pub(super) fn volume<'a>(&'a self, ext: &'a Ext, system: &'a SystemBlocks) -> Volume<'a> {
        let committing = self.committing();
        Volume {
            ext,
            superblock: &self.superblock,
            groups: &self.groups,
            system,
            held: [
                &self.reserved,
                &self.running.freed,
                committing.map_or(&[], |transaction| &transaction.freed),
            ],
        }
    }

    /// Gives reserved blocks back.
    pub(super) fn unreserve(&mut self, segments: &[Segment]) {
        for blocks in segments.iter().filter_map(Segment::new_blocks) {
            if let Some(index) = self.reserved.iter().position(|&other| other == blocks) {
                self.reserved.swap_remove(index);
            }
        }
    }

    /// Whether the running transaction has an operation.
    pub(super) fn has_changes(&self) -> bool {
        !self.running.blocks.is_empty() || self.running.has_superblock
    }

    /// Whether freed blocks wait for the end of a transaction.
    pub(super) fn has_waiting_blocks(&self) -> bool {
        !self.running.freed.is_empty()
            || self
                .committing()
                .is_some_and(|transaction| !transaction.freed.is_empty())
    }

    /// The first block of a range that is not in its place on the disk yet.
    pub(super) fn first_staged(&self, start: u64, count: u64) -> Option<(u64, &[u8])> {
        let range = || start..start.saturating_add(count);
        let running = self.running.blocks.range(range()).first();
        let committing = self
            .committing()
            .and_then(|transaction| transaction.blocks.range(range()).first());
        let first = match (running, committing) {
            (Some(running), Some(committing)) if committing.0 < running.0 => committing,
            (Some(first), _) | (None, Some(first)) => first,
            (None, None) => return None,
        };
        Some((first.0, &first.1))
    }

    /// Whether the journal or a transaction can write to one of the blocks.
    pub(super) fn is_logged(&self, start: u64, count: u64) -> bool {
        self.first_staged(start, count).is_some()
            || self
                .logged
                .range(start..start.saturating_add(count))
                .next()
                .is_some()
    }

    /// Whether the running transaction should end now, so that the next ones
    /// fit too.
    pub(super) fn is_large(&self) -> bool {
        self.shape.is_some_and(|shape| {
            self.running.blocks.len() > self.most_blocks.min(shape.space() / 4)
        })
    }

    /// Adds an operation to the running transaction. Returns `false` if the
    /// transaction must end before that.
    ///
    /// `sealed` gets the old content of the blocks, so that the caller can free it after
    /// its lock.
    pub(super) fn merge(
        &mut self,
        sealed: &mut Sealed,
        orphans: Vec<u32>,
        time: ExtTimestamp,
    ) -> Result<bool> {
        let blocks: usize = sealed.stages.iter().map(Vec::len).sum();
        let freed = |runs: &[(u64, u64)]| -> usize {
            runs.iter()
                .map(|&(start, count)| self.logged.range(start..start + count).count())
                .sum()
        };
        let revokes = freed(&sealed.freed) + freed(&self.running.freed);
        let fits = self
            .shape
            // One more for the superblock.
            .is_none_or(|shape| shape.fits(self.running.blocks.len() + blocks + 1, revokes));
        if !fits {
            if !self.has_changes() {
                return Err(ExtError::JournalTooSmall);
            }
            return Ok(false);
        }
        // All memory comes before the first change.
        self.running.blocks.try_reserve(blocks)?;
        self.running.freed.try_reserve(sealed.freed.len())?;
        for (block, content) in sealed.stages.iter_mut().flatten() {
            if let Some(old) = self.running.blocks.get_mut(block) {
                core::mem::swap(old, content);
            } else {
                self.running
                    .blocks
                    .insert(*block, core::mem::take(content))?;
            }
        }
        for &(start, count) in &sealed.freed {
            // Nothing reads a free block again.
            self.running.blocks.remove_range(start..start + count);
            self.running.freed.push((start, count));
        }
        self.running.time = time;
        self.running.has_superblock |= sealed.superblock.is_some();
        self.apply(sealed, orphans);
        Ok(true)
    }

    /// Takes over the state after an operation.
    pub(super) fn apply(&mut self, sealed: &mut Sealed, orphans: Vec<u32>) {
        if let Some(superblock) = &mut sealed.superblock {
            core::mem::swap(&mut self.superblock, superblock);
        }
        for (group, descriptor) in sealed.groups.drain(..) {
            self.groups[group as usize] = descriptor;
        }
        self.orphans = orphans;
    }

    /// Starts the commit of the running transaction. Returns it with the blocks
    /// that it must revoke, or `None` if it is empty.
    pub(super) fn start_commit(&mut self) -> Result<Option<(Committing, Vec<u64>)>> {
        if !self.has_changes() {
            return Ok(None);
        }
        // All memory comes before the first change, so a failure only delays the
        // commit. More blocks in `logged` do no harm.
        let mut revokes = Vec::new();
        for &(start, count) in &self.running.freed {
            for &block in self.logged.range(start..start + count) {
                try_push(&mut revokes, block)?;
            }
        }
        revokes.sort_unstable();
        revokes.dedup();
        self.logged.extend(self.running.blocks.keys().copied())?;
        let transaction = Shared::try_new(Once::new())?;
        if self.running.has_superblock {
            let content = try_to_vec(&self.superblock)?.into_boxed_slice();
            self.logged.insert(self.host.0)?;
            self.running.blocks.insert(self.host.0, content)?;
        }
        let next = Transaction {
            number: self.running.number + 1,
            ..Transaction::default()
        };
        transaction.call_once(|| core::mem::replace(&mut self.running, next));
        self.committing = Some(transaction.clone());
        Ok(Some((transaction, revokes)))
    }

    /// Ends the commit: the blocks are in the journal and in their places.
    /// `restarted` means that the journal has only this transaction.
    pub(super) fn end_commit(&mut self, revokes: &[u64], restarted: bool) {
        let committing = self.committing.take();
        let Some(transaction) = committing.as_ref().and_then(|cell| cell.get()) else {
            return;
        };
        if restarted {
            // A block of the next transaction is staged, so it does not need to
            // be here.
            self.logged
                .retain(|block| transaction.blocks.get(block).is_some());
        } else {
            for block in revokes {
                self.logged.remove(block);
            }
        }
    }
}
