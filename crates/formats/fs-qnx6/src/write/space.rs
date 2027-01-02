//! Which blocks are free.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};

use crate::{Qnx6Error, Result};

/// Blocks that are together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Run {
    pub(super) start: u32,
    pub(super) length: u32,
}

impl Run {
    pub(super) fn blocks(self) -> core::ops::Range<u32> {
        self.start..self.start + self.length
    }
}

/// Adds a block to a list of runs.
pub(super) fn push_block(runs: &mut Vec<Run>, block: u32) -> Result<()> {
    if let Some(last) = runs.last_mut()
        && last.start + last.length == block
    {
        last.length += 1;
        return Ok(());
    }
    Ok(try_push(
        runs,
        Run {
            start: block,
            length: 1,
        },
    )?)
}

/// One bit for each block.
struct Bits(Vec<u64>);

impl Bits {
    fn word(&self, index: usize) -> u64 {
        self.0.get(index).copied().unwrap_or(0)
    }

    fn get(&self, block: u32) -> bool {
        self.word(block as usize / 64) & (1 << (block % 64)) != 0
    }

    fn set(&mut self, block: u32) {
        self.0[block as usize / 64] |= 1 << (block % 64);
    }

    fn clear(&mut self, block: u32) {
        self.0[block as usize / 64] &= !(1 << (block % 64));
    }
}

/// The blocks of the volume.
///
/// A block is free only if no list has it. Thus a block that a change frees stays
/// as it is until no snapshot on the source needs it.
pub(super) struct Space {
    /// The blocks of the next snapshot.
    used: Bits,
    /// The blocks of the last snapshot on the source.
    committed: Bits,
    /// The blocks of the snapshot that is on its way to the source.
    committing: Option<Bits>,
    /// Blocks that no snapshot has: new ones without an owner yet, and those of
    /// removed files with a handle.
    held: Bits,
    blocks: u32,
    free: u32,
    /// Where the search for a free block starts.
    next: u32,
}

impl Space {
    /// `words` is the bitmap of the snapshot.
    pub(super) fn new(mut words: Vec<u64>, blocks: u32) -> Result<Self> {
        // The bits after the last block are set, so a search never finds them.
        let whole = blocks as usize / 64;
        if let Some(last) = words.get_mut(whole) {
            *last |= u64::MAX << (blocks % 64);
        }
        if let Some(rest) = words.get_mut(whole + 1..) {
            rest.fill(u64::MAX);
        }
        let mut held = Vec::new();
        held.try_reserve_exact(words.len())?;
        held.resize(words.len(), 0);
        let mut space = Self {
            committed: Bits(try_to_vec(&words)?),
            used: Bits(words),
            committing: None,
            held: Bits(held),
            blocks,
            free: 0,
            next: 0,
        };
        space.count();
        Ok(space)
    }

    fn taken_word(&self, index: usize) -> u64 {
        let committing = self.committing.as_ref().map_or(0, |bits| bits.word(index));
        self.used.word(index) | self.committed.word(index) | committing | self.held.word(index)
    }

    fn is_taken(&self, block: u32) -> bool {
        self.taken_word(block as usize / 64) & (1 << (block % 64)) != 0
    }

    fn count(&mut self) {
        let words = 0..self.used.0.len();
        self.free = words
            .map(|index| self.taken_word(index).count_zeros())
            .sum();
    }

    /// The blocks that a change can take now.
    pub(super) const fn free(&self) -> u32 {
        self.free
    }

    /// The blocks that the next snapshot does not have.
    pub(super) fn unused(&self) -> u32 {
        self.used.0.iter().map(|word| word.count_zeros()).sum()
    }

    /// The blocks that no change can use after the next snapshot either.
    pub(super) fn occupied(&self) -> u32 {
        let held: u32 = self.held.0.iter().map(|word| word.count_ones()).sum();
        self.blocks - self.unused() + held
    }

    /// Whether no snapshot on the source has the block, so a change can write to it
    /// again.
    pub(super) fn is_fresh(&self, block: u32) -> bool {
        let committing = self.committing.as_ref().is_some_and(|bits| bits.get(block));
        !self.committed.get(block) && !committing
    }

    /// Whether an object or a request has the block.
    pub(super) fn has_owner(&self, block: u32) -> bool {
        self.used.get(block) || self.held.get(block)
    }

    /// Takes `count` free blocks. They are held until [`adopt`](Self::adopt).
    pub(super) fn allocate(&mut self, mut count: u32, runs: &mut Vec<Run>) -> Result<()> {
        if count > self.free {
            return Err(Qnx6Error::DiskFull);
        }
        let mut block = self.next;
        while count > 0 {
            if block >= self.blocks {
                block = 0;
            }
            if block.is_multiple_of(64) && self.taken_word(block as usize / 64) == u64::MAX {
                block += 64;
                continue;
            }
            if !self.is_taken(block) {
                push_block(runs, block)?;
                self.held.set(block);
                self.free -= 1;
                count -= 1;
            }
            block += 1;
        }
        self.next = block;
        Ok(())
    }

    /// Gives held blocks to the next snapshot.
    pub(super) fn adopt(&mut self, run: Run) {
        for block in run.blocks() {
            if !self.held.get(block) {
                continue;
            }
            self.held.clear(block);
            self.used.set(block);
        }
    }

    /// Takes blocks from the next snapshot, and holds them for a removed file.
    pub(super) fn retire(&mut self, run: Run) {
        for block in run.blocks() {
            if !self.used.get(block) {
                continue;
            }
            self.used.clear(block);
            self.held.set(block);
        }
    }

    /// Takes the blocks from their owner.
    pub(super) fn release(&mut self, run: Run) {
        for block in run.blocks() {
            if !self.has_owner(block) {
                continue;
            }
            self.used.clear(block);
            self.held.clear(block);
            if !self.is_taken(block) {
                self.free += 1;
            }
        }
    }

    /// A copy of the next snapshot for [`start_commit`](Self::start_commit).
    pub(super) fn snapshot(&self) -> Result<Vec<u64>> {
        Ok(try_to_vec(&self.used.0)?)
    }

    pub(super) fn start_commit(&mut self, snapshot: Vec<u64>) {
        self.committing = Some(Bits(snapshot));
    }

    /// The new snapshot is on the source, so the blocks of the old one are free.
    pub(super) fn end_commit(&mut self) {
        if let Some(committing) = self.committing.take() {
            self.committed = committing;
            self.count();
        }
    }

    /// Whether the next snapshot has another bitmap in these words.
    pub(super) fn has_changed(&self, words: core::ops::Range<usize>) -> bool {
        let range = words.start.min(self.used.0.len())..words.end.min(self.used.0.len());
        self.used.0[range.clone()] != self.committed.0[range]
    }

    /// Writes the bitmap of the next snapshot from the word `first`. Bit 0 of the
    /// first byte is the first block, in both byte orders.
    pub(super) fn store(&self, first: usize, bytes: &mut [u8]) {
        for (index, bytes) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let word = self.used.0.get(first + index).copied();
            *bytes = word.unwrap_or(u64::MAX).to_le_bytes();
        }
    }
}
