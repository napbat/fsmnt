//! How the changes get to the devices.
//!
//! 1. With the lock of the metadata, a commit completes the trees of the running
//!    transaction: the references, the free space, the groups and the roots. Then the
//!    blocks do not change any more, and the next transaction begins.
//! 2. Without that lock, it writes the blocks. All of them go to space that the last
//!    transaction does not use. Then it flushes the devices.
//! 3. It writes the superblocks, and flushes again. Only then the space that the
//!    transaction made free can get new content.
//!
//! If a write fails, the transaction stays in memory. The next commit starts with the
//! same writes, because nobody knows which superblocks the devices have.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use fsmnt_parser_core::memory::{Shared, sort_by_key, try_zeroed};
use spin::Once;

use super::chunks::DEVICE_TREE;
use super::device::{Blocks, Volume};
use super::extent::EXTENT_TREE;
use super::free_space::FREE_SPACE_TREE;
use super::state::{Block, Change, Entry, Metadata};
use super::superblock::Roots;
use super::{BtrfsWriter, TRANSACTION_BYTES};
use crate::chunk::content;
use crate::io::{ReadAt, WriteAt};
use crate::item::{
    CHECKSUM_TREE_OBJECT_ID, CHUNK_TREE_OBJECT_ID, FS_TREE_OBJECT_ID, ROOT_TREE_OBJECT_ID,
};
use crate::superblock::RawDeviceItem;
use crate::{BtrfsError, BtrfsTimestamp, DiskKey, Result};

/// How often a request tries to get more space.
const LAST_TRY: u32 = 12;
/// The largest write of tree blocks.
const WRITE_BYTES: usize = 256 << 10;
/// The tree of the quotas, and its item for the state.
const QUOTA_TREE: u64 = 8;
const QUOTA_STATE: u8 = 240;
/// The numbers of the quotas do not have all changes.
const QUOTA_INCONSISTENT: u8 = 1 << 2;

/// A transaction that does not change any more, and is not on the devices yet.
pub(super) struct Frozen {
    generation: u64,
    /// Sorted by the address.
    blocks: Vec<(u64, Block)>,
    superblock: Vec<u8>,
    devices: Vec<RawDeviceItem>,
}

/// What can give more space.
enum Step {
    Commit,
    Chunk,
    /// Files without a name and without a handle.
    Files,
}

/// How many steps a request took to get more space.
#[derive(Default)]
struct Tries {
    data: u32,
    metadata: u32,
}

/// Which space an operation can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// It leaves the reserve.
    Space,
    /// It also writes data of a file.
    Data,
    /// It can use the reserve, because it makes space free.
    Release,
}

impl Change<'_> {
    /// Completes the trees of the transaction.
    #[inline(never)]
    fn complete_trees(&mut self) -> Result<()> {
        loop {
            // Each step can copy blocks, which changes references again. The copies of a
            // transaction need no other copies, so this ends.
            let references = self.run_references()?;
            let space = self.write_free_space()?;
            let groups = self.write_groups()?;
            let roots = self.write_roots()?;
            if !(references || space || groups || roots) {
                return Ok(());
            }
        }
    }

    /// Notes that the numbers of the quotas are old. A system counts them again then.
    #[inline(never)]
    fn mark_quotas(&mut self) -> Result<()> {
        if !self.state.has_quotas {
            return Ok(());
        }
        let key = DiskKey::range_start(0, QUOTA_STATE);
        let Some(item) = self.item(QUOTA_TREE, key)? else {
            return Ok(());
        };
        if item.len() > 16 {
            // Linux also writes the number of each transaction there.
            let generation = self.state.generation.to_le_bytes();
            self.edit(QUOTA_TREE, key, |bytes| {
                bytes[8..16].copy_from_slice(&generation);
                bytes[16] |= QUOTA_INCONSISTENT;
            })?;
        }
        Ok(())
    }

    /// The bytes that a commit needs at most, if it has `pending` extents to change.
    fn commit_cost(&self, pending: usize) -> u64 {
        let node = self.geometry().node();
        let pending = pending as u64;
        let (mut blocks, mut levels) = (0, 0);
        for root in &self.state.roots {
            if matches!(
                root.id,
                EXTENT_TREE | FREE_SPACE_TREE | CHECKSUM_TREE_OBJECT_ID
            ) {
                blocks += root.used / node;
                levels += u64::from(root.level) + 1;
            }
        }
        // Each extent changes a leaf of each tree, or all blocks of the trees change. An
        // extent needs less than 128 bytes in all trees, and a divided block is half full.
        let all = blocks + levels + pending * 256 / node;
        (all.min(pending * levels * 2) + levels + 24) * node
    }

    /// Checks that a commit has enough space after this operation.
    #[inline(never)]
    pub(super) fn check_space(&self, need: Need) -> Result<()> {
        let pending = self.state.references.pending;
        let mut cost = self.commit_cost(pending);
        if need != Need::Release {
            cost += self.commit_cost(64) + 24 * self.geometry().node();
        }
        if self.state.space.metadata_free() < cost {
            return Err(BtrfsError::DiskFull);
        }
        Ok(())
    }
}

impl Metadata {
    pub(super) fn is_large(&self, node_size: usize) -> bool {
        // Each extent needs a leaf of the extent tree at most, and some memory.
        self.dirty * node_size > TRANSACTION_BYTES || self.references.pending > 1 << 14
    }

    /// Ends the running transaction in memory. If that fails, it goes on.
    #[inline(never)]
    fn freeze(&mut self, io: &dyn Blocks, time: BtrfsTimestamp) -> Result<()> {
        self.complete_trees(io, time)?;
        self.seal(io, time)
    }

    #[inline(never)]
    fn complete_trees(&mut self, io: &dyn Blocks, time: BtrfsTimestamp) -> Result<()> {
        self.change(io, time, |change| {
            change.mark_quotas()?;
            change.complete_trees()
        })
    }

    #[inline(never)]
    fn seal(&mut self, io: &dyn Blocks, time: BtrfsTimestamp) -> Result<()> {
        let cell = Shared::try_new(Once::new())?;
        let sealed = self.change(io, time, |change| change.seal())?;
        self.start_next(sealed, cell);
        Ok(())
    }

    /// Keeps the blocks of the transaction for the devices, and begins the next one.
    #[inline(never)]
    fn start_next(&mut self, sealed: Sealed, cell: Shared<Once<Frozen>>) {
        let (superblock, devices, mut blocks) = sealed;
        for (logical, entry) in self.blocks.iter_mut() {
            if let Entry::Dirty(dirty) = entry {
                let block = dirty.block.clone();
                block.call_once(|| core::mem::take(&mut dirty.data));
                blocks.push((logical, block.clone()));
                *entry = Entry::Frozen(block);
            }
        }
        sort_by_key(&mut blocks, |(logical, _)| *logical);
        self.dirty = 0;
        self.superblock.replace(&superblock);
        self.references.clear();
        self.space.committing = core::mem::take(&mut self.space.pinned);
        let generation = self.generation;
        self.generation += 1;
        self.has_changes = false;
        cell.call_once(|| Frozen {
            generation,
            blocks,
            superblock,
            devices,
        });
        self.frozen = Some(cell);
    }

    /// The transaction is on the devices.
    fn thaw(&mut self, frozen: &Frozen) {
        for (logical, block) in &frozen.blocks {
            self.blocks.remove(*logical);
            self.cache.put(*logical, block.clone());
        }
        self.frozen = None;
    }
}

type Sealed = (Vec<u8>, Vec<RawDeviceItem>, Vec<(u64, Block)>);

impl Change<'_> {
    /// Makes the superblock, and gets the memory for the rest of the commit.
    #[inline(never)]
    fn seal(&self) -> Result<Sealed> {
        let root = |tree| self.view().root(tree);
        let roots = Roots {
            root: root(ROOT_TREE_OBJECT_ID)?,
            chunk: root(CHUNK_TREE_OBJECT_ID)?,
            extent: root(EXTENT_TREE)?,
            files: root(FS_TREE_OBJECT_ID)?,
            device: root(DEVICE_TREE)?,
            checksum: root(CHECKSUM_TREE_OBJECT_ID)?,
        };
        let used = self.state.space.groups.iter().map(|group| group.used).sum();
        let superblock = self
            .state
            .superblock
            .seal(self.state.generation, used, &roots)?;
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(self.state.dirty)?;
        Ok((superblock, self.state.superblock.devices()?, blocks))
    }
}

impl<R: ReadAt + WriteAt> Volume<R> {
    /// Writes tree blocks, with their checksums.
    #[inline(never)]
    fn write_blocks(&self, blocks: &[(u64, Block)]) -> Result<()> {
        let size = self.geometry.node_size;
        let most = WRITE_BYTES / size;
        let mut buffer = match try_zeroed(most.min(blocks.len()) * size) {
            Ok(buffer) => buffer,
            Err(_) => try_zeroed(size)?,
        };
        let most = buffer.len() / size;
        let mut next = 0;
        while let Some(&(first, _)) = blocks.get(next) {
            let run = blocks[next..]
                .iter()
                .take(most)
                .enumerate()
                .take_while(|(index, (logical, _))| *logical == first + (index * size) as u64)
                .count();
            for ((_, block), bytes) in blocks[next..next + run]
                .iter()
                .zip(buffer.chunks_exact_mut(size))
            {
                let Some(data) = block.get() else {
                    return Err(BtrfsError::MalformedTreeBlock { logical: first });
                };
                bytes.copy_from_slice(data);
                let sum = self.geometry.checksum.compute(&bytes[32..]);
                bytes[..32].copy_from_slice(&sum);
            }
            self.write(first, &buffer[..run * size])?;
            next += run;
        }
        Ok(())
    }
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Brings all changes until now to the devices, as one transaction. A crash leaves
    /// all of it or nothing.
    ///
    /// Calls that come at the same time share a transaction, and other requests go on.
    /// The writer has no log for single files, as `fsync` of Linux does, so this also
    /// takes the time for the other files.
    ///
    /// # Errors
    ///
    /// Returns an error if a device fails or if the system has no memory. The changes
    /// stay in memory, and the next call tries again. The volume then has the last
    /// transaction, or the new one.
    pub fn flush(&self) -> Result<()> {
        let wanted = {
            let metadata = self.metadata.share();
            if metadata.has_changes {
                metadata.generation
            } else if metadata.frozen.is_some() {
                metadata.generation - 1
            } else {
                return Ok(());
            }
        };
        let mut done = self.journal.lock();
        if *done >= wanted {
            return Ok(());
        }
        // A commit that failed comes first.
        self.write_frozen(&mut done)?;
        if *done < wanted {
            self.freeze()?;
            self.write_frozen(&mut done)?;
        }
        Ok(())
    }

    /// Ends the running transaction in memory.
    #[inline(never)]
    fn freeze(&self) -> Result<()> {
        loop {
            let mut metadata = self.metadata.lock();
            let time = metadata.time;
            match metadata.freeze(&self.volume, time) {
                // The estimate of the space was too low.
                Err(BtrfsError::DiskFull) => {
                    drop(metadata);
                    self.add_chunk(content::METADATA)?;
                }
                result => return result,
            }
        }
    }

    /// Writes the transaction that is complete in memory, if there is one.
    #[inline(never)]
    fn write_frozen(&self, done: &mut u64) -> Result<()> {
        let frozen = self.metadata.share().frozen.clone();
        let Some(frozen) = frozen.as_ref().and_then(|frozen| frozen.get()) else {
            return Ok(());
        };
        self.volume.write_blocks(&frozen.blocks)?;
        self.volume.flush()?;
        self.volume
            .write_superblocks(&frozen.superblock, &frozen.devices)?;
        self.volume.flush()?;
        let mut metadata = self.metadata.lock();
        metadata.thaw(frozen);
        metadata.space.end_commit(&self.users);
        *done = frozen.generation;
        Ok(())
    }

    /// Runs one operation: all of it, or nothing if it fails. It is in memory then, until
    /// the next commit. `operation` can run more than one time. `done` runs after it,
    /// before any other operation.
    pub(super) fn run<T>(
        &self,
        time: BtrfsTimestamp,
        need: Need,
        operation: impl Fn(&mut Change<'_>) -> Result<T>,
        done: impl Fn(&T),
    ) -> Result<T> {
        self.with_space(time, need, || self.run_once(time, need, &operation, &done))
    }

    /// Does the same as [`run`](Self::run), but does not try to get more space.
    #[inline(never)]
    pub(super) fn run_once<T>(
        &self,
        time: BtrfsTimestamp,
        need: Need,
        operation: impl Fn(&mut Change<'_>) -> Result<T>,
        done: impl Fn(&T),
    ) -> Result<T> {
        let mut metadata = self.metadata.lock();
        let first = metadata.space.dropped.len();
        let result = metadata.change(&self.volume, time, |change| {
            let value = operation(change)?;
            change.end_dropped(first)?;
            change.check_space(need)?;
            Ok(value)
        });
        metadata.space.end_change(&self.users);
        if let Ok(value) = &result {
            metadata.time = time;
            done(value);
            if metadata.is_large(self.volume.geometry.node_size) {
                self.must_commit.store(true, Ordering::Relaxed);
            }
        }
        result
    }

    /// Calls `request` again and again while the volume is full and the writer can do
    /// something for that.
    ///
    /// This and the commit of a large transaction are not inside an operation, because
    /// both need much of the stack.
    pub(super) fn with_space<T>(
        &self,
        time: BtrfsTimestamp,
        need: Need,
        request: impl Fn() -> Result<T>,
    ) -> Result<T> {
        let mut tries = Tries::default();
        loop {
            match request() {
                Err(BtrfsError::DiskFull) if self.make_space(&mut tries, need, time)? => {}
                Ok(value) => {
                    if self.must_commit.load(Ordering::Relaxed) {
                        self.commit_large()?;
                    }
                    return Ok(value);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Commits a transaction that needs much memory.
    #[inline(never)]
    fn commit_large(&self) -> Result<()> {
        self.must_commit.store(false, Ordering::Relaxed);
        match self.flush() {
            // The operation before is done. The next one tries again.
            Err(BtrfsError::OutOfMemory | BtrfsError::DiskFull) => Ok(()),
            result => result,
        }
    }

    /// Tries to get more space. Each call does the next step. Returns `false` after the
    /// last one.
    #[inline(never)]
    fn make_space(&self, tries: &mut Tries, need: Need, time: BtrfsTimestamp) -> Result<bool> {
        let lacks_data = need == Need::Data && !self.metadata.share().space.has_free_data();
        let (kind, count) = if lacks_data {
            (content::DATA, &mut tries.data)
        } else {
            (content::METADATA, &mut tries.metadata)
        };
        loop {
            *count += 1;
            let step = match *count {
                // Data gets all the space that no chunk has, but a chunk for the trees is
                // only for a volume that stays full after a commit.
                1 if lacks_data => Step::Chunk,
                2 | 4 if !lacks_data => Step::Chunk,
                3 if need != Need::Release => Step::Files,
                // Other threads can have taken the space of the first commit. At the end,
                // nobody makes space free any more, and a commit has nothing to do.
                1..=LAST_TRY => Step::Commit,
                _ => return Ok(false),
            };
            let has_more = match step {
                Step::Commit => self.commit_held()?,
                Step::Chunk => match self.add_chunk(kind) {
                    Ok(()) => true,
                    Err(BtrfsError::DiskFull) => false,
                    Err(error) => return Err(error),
                },
                Step::Files => {
                    let found = self.shrink_leftovers(time)?;
                    if found {
                        // There can be more of them.
                        *count -= 1;
                    }
                    found && self.commit_held()?
                }
            };
            if has_more {
                return Ok(true);
            }
        }
    }

    /// Commits if that can make space free. Returns whether it did.
    pub(super) fn commit_held(&self) -> Result<bool> {
        let has_held = {
            let metadata = self.metadata.share();
            metadata.has_changes || metadata.frozen.is_some() || metadata.space.has_held()
        };
        if has_held {
            self.flush()?;
            self.wait_for_users();
        }
        Ok(has_held)
    }

    /// Waits until the requests that began before are done, and frees the space that only
    /// they used. New requests go on.
    pub(super) fn wait_for_users(&self) {
        // The requests before are in the present phase or in the one before.
        for _ in 0..2 {
            let old = self.metadata.lock().space.next_phase(&self.users);
            self.users.wait(old);
        }
        self.metadata.lock().space.release(&self.users);
    }

    /// Makes a new chunk.
    #[inline(never)]
    pub(super) fn add_chunk(&self, kind: u64) -> Result<()> {
        let mut metadata = self.metadata.lock();
        let time = metadata.time;
        // The chunk tree needs a few blocks itself.
        let least = 16 * self.volume.geometry.node();
        let kinds = [content::SYSTEM, kind];
        let needs_system = metadata.space.system_free() < least;
        for kind in &kinds[usize::from(!needs_system)..] {
            metadata.change(&self.volume, time, |change| {
                change.add_chunk(*kind)?;
                change.check_space(Need::Release)
            })?;
        }
        Ok(())
    }
}
