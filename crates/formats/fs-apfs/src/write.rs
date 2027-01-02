//! The write side of an APFS volume.
//!
//! [`ApfsWriter`] changes the files and directories of one volume. APFS never changes a
//! block that the last checkpoint uses. So the container has a valid state at each moment.
//!
//! # Plan
//!
//! A container has checkpoints. Each one is a superblock in a ring, with the objects that
//! are only in memory while the container is in use: the space manager and its two free
//! queues. From there, the object map of the container leads to the superblock of each
//! volume. A volume has an object map of its own, the catalog, and the tree of its extents.
//!
//! A change moves each block that it changes:
//!
//! - A node of the catalog is a virtual object. It gets a new block, and the object map of
//!   the volume gets the new place. So the nodes above it do not change. All new places are
//!   in memory until a commit, which stores them in the object map one time.
//! - A node of an object map or of the tree of the extents has its block number as its
//!   name. So the nodes above it change too.
//! - New data of a file always goes to new blocks.
//! - An old block goes to the free queue with the number of the transaction. The transaction
//!   after that one makes it free.
//! - A snapshot has an old superblock of the volume, and the object map keeps the places of
//!   its catalog nodes. A change does not free a block that the last snapshot has. The tree
//!   of the extents starts empty after a snapshot, so a block that is not in it belongs to
//!   one.
//!
//! The modules:
//!
//! - `runs` has sets of blocks.
//! - `space` reads the space manager, and makes its blocks for a checkpoint.
//! - `node` makes the bytes of a B-tree node.
//! - `change` is one change of the metadata: all of it, or nothing. It edits the trees.
//! - `extent` keeps the blocks of files and counts who uses them.
//! - `record` makes the records of the catalog.
//! - `namespace` creates, removes and moves files and directories, and their attributes.
//! - `file` reads and writes the data of open files.
//! - `commit` makes a checkpoint.
//!
//! # Locks
//!
//! A request locks in this order: the writes of an open file, its blocks, the commit, the
//! metadata. It reads and writes the data of files without the lock of the metadata.

use alloc::boxed::Box;

use fsmnt_parser_core::memory::{Shared, try_box_with};
use fsmnt_parser_core::open_files::{FilesOwner, OpenFiles};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::Once;

use crate::btree::{BtreeNode, BtreeNodeCache};
use crate::error::{ApfsError, Result};
use crate::io::{ReadAt, WriteAt};

mod bytes;
mod change;
mod commit;
mod extent;
mod file;
mod namespace;
mod node;
mod open;
mod record;
mod runs;
mod space;

pub use file::{ApfsHandle, ApfsObject};
pub use namespace::{ApfsAttributeChange, ApfsNewKind, ApfsNewObject, ApfsTimes};

use change::{Change, Numbered, View};
use commit::{Checkpoint, Frozen};
use file::Node;
use record::NameRule;
use runs::{Run, RunSet};
use space::Space;

/// The first change after this number of metadata blocks in memory makes a checkpoint.
const MAX_BLOCKS: usize = 1024;
/// The blocks that only a commit can take, and a half of them a removal. A commit changes
/// the object maps, and a full volume must still have a checkpoint.
const COMMIT_BLOCKS: u64 = 128;

/// The blocks that a change can take.
#[derive(Clone, Copy, Debug)]
enum Room {
    Free,
    /// Also a part of the blocks for the commit, for a change that frees others.
    Reserve,
}

/// The numbers and the roots that a change can change.
#[derive(Clone, Copy, Debug)]
struct Numbers {
    extents: u64,
    volume_map: u64,
    container_map: u64,
    /// The next identifier of a virtual object.
    next_oid: u64,
    /// The next identifier of a file, a stream or a name.
    next_object: u64,
    files: u64,
    directories: u64,
    links: u64,
    others: u64,
    /// The blocks that the volume has.
    blocks: u64,
    taken: u64,
    freed: u64,
    /// The time of the last change.
    time: u64,
}

impl Numbers {
    const fn count_taken(&mut self, blocks: u64) {
        self.blocks += blocks;
        self.taken += blocks;
    }

    const fn count_freed(&mut self, blocks: u64) {
        self.blocks = self.blocks.saturating_sub(blocks);
        self.freed += blocks;
    }
}

/// The next checkpoint, which one request changes at a time.
struct Metadata {
    block_size: u32,
    /// The blocks of the container.
    blocks: u64,
    /// The transaction that collects the changes.
    xid: u64,
    /// The last snapshot of the volume, or zero.
    snapshot: u64,
    /// The virtual object with the root of the catalog.
    catalog: u64,
    is_hashed: bool,
    names: NameRule,
    numbers: Numbers,
    /// Changed nodes, by their block.
    nodes: Numbered<BtreeNode>,
    /// The new places of virtual objects. Zero is the place of a removed one.
    places: Numbered<u64>,
    space: Box<Space>,
    /// Blocks that are new in this transaction.
    fresh: RunSet,
    /// Blocks that a request took for data which is not in a file yet.
    reserved: RunSet,
    reserved_runs: usize,
    /// Blocks that the last checkpoint uses, and the next one does not.
    pending: RunSet,
    /// Blocks of removed files that a handle still reads.
    held: RunSet,
    cache: BtreeNodeCache,
    checkpoint: Box<Checkpoint>,
    frozen: Option<Shared<Once<Frozen>>>,
    /// The number of the last change.
    changes: u64,
    files: OpenFiles<Node>,
    locks: Locks,
}

/// Changes the files and directories of one volume in an APFS container.
///
/// While an `ApfsWriter` exists, nothing else can write to the container. Another reader
/// sees the last checkpoint, but only until the one after the next one.
///
/// # What checked the result
///
/// The tools of Linux: `apfsck` of `apfsprogs`, the kernel module `linux-apfs-rw`, and the
/// tests of this crate. `testdata/check-with-linux.sh` runs them. No tool could make a
/// container with several volumes for these tests. **No macOS has checked it.** So keep a copy of a container that
/// has the only version of your files.
///
/// # What it refuses
///
/// An encrypted or sealed volume, a Fusion drive, a container with features that this
/// crate does not know, one with unfinished work of macOS, one whose space tables need two
/// levels (more than about 3 TB), and one that was not closed.
///
/// # Checkpoints
///
/// A change is in memory, apart from the data of files, until a checkpoint has it. A stop
/// of the system at any point leaves the last checkpoint. The writer makes one:
///
/// - in [`flush`](Self::flush) and [`finish`](Self::finish),
/// - before a change, if 1024 blocks of metadata are in memory,
/// - if the container is full, because that frees the blocks of the checkpoint before.
///
/// The writer has no timer, so the program must call `flush` from time to time. Until
/// `finish`, the first block of the container has an old superblock. This tells other
/// programs that the container is in use.
///
/// # Many requests at the same time
///
/// - Reads and writes of files run at the same time.
/// - Writes to the same file run one after the other.
/// - Requests wait for each other for changes of the metadata, which are in memory.
pub struct ApfsWriter<S> {
    source: S,
    block_size: u32,
    metadata: Lock<Box<Metadata>>,
    /// The number of the last change that is on the source. A commit has the lock.
    journal: Lock<u64>,
    /// Recognizes the handles without the lock.
    owner: FilesOwner,
}

impl<S> core::fmt::Debug for ApfsWriter<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApfsWriter")
            .field("block_size", &self.block_size)
            .finish_non_exhaustive()
    }
}

impl<S: WriteAt> ApfsWriter<S> {
    /// Opens the volume with the index `volume` for changes. It writes nothing.
    ///
    /// A program that stopped without [`finish`](Self::finish) leaves a container that was
    /// not closed. Its last checkpoint is complete. With `accepts_unclosed`, the writer
    /// goes on from there.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotClosed`] for such a container without `accepts_unclosed`,
    /// [`ApfsError::Unsupported`] for something that the writer does not know,
    /// [`ApfsError::NotFound`] without the volume, and another error if the container is
    /// damaged or if `locks` gives no lock.
    pub fn new(source: S, volume: usize, accepts_unclosed: bool, locks: Locks) -> Result<Self> {
        let metadata = Metadata::open(&source, volume, accepts_unclosed, locks)?;
        Ok(Self {
            block_size: metadata.block_size,
            owner: metadata.files.owner(),
            journal: Lock::new(locks, LockRank::Journal, 0)?,
            metadata: Lock::new(locks, LockRank::Metadata, metadata)?,
            source,
        })
    }

    /// The source of the container. It has the last checkpoint.
    #[must_use]
    pub const fn source(&self) -> &S {
        &self.source
    }

    /// The size of a block in bytes.
    #[must_use]
    pub const fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Returns the number of blocks that new files can have. All volumes of the container
    /// share them. This includes the blocks that the next checkpoints free.
    #[must_use]
    pub fn free_blocks(&self) -> u64 {
        let mut metadata = self.metadata.lock();
        metadata.free_removed();
        let count = |runs: &[Run]| -> u64 { runs.iter().map(|run| run.length).sum() };
        let queued: u64 = metadata.space.queued() + count(metadata.pending.runs());
        (metadata.space.free() + queued)
            .saturating_sub(count(metadata.held.runs()) + metadata.keep())
    }

    /// Calls `read` while no metadata changes.
    fn view<R>(&self, read: impl FnOnce(&View<'_, S>) -> Result<R>) -> Result<R> {
        let metadata = &**self.metadata.share();
        read(&View {
            metadata,
            source: &self.source,
        })
    }

    /// Runs one change. If the container is full, checkpoints free blocks, and the change
    /// runs again.
    fn change<R>(
        &self,
        time: u64,
        change: impl FnMut(&mut Change<'_, S>) -> Result<R>,
    ) -> Result<R> {
        self.change_with(time, Room::Free, change)
    }

    fn change_with<R>(
        &self,
        time: u64,
        room: Room,
        mut change: impl FnMut(&mut Change<'_, S>) -> Result<R>,
    ) -> Result<R> {
        if self.metadata.share().is_full() {
            self.flush()?;
        }
        let result = self
            .metadata
            .lock()
            .change(&self.source, time, room, &mut change);
        if !matches!(result, Err(ApfsError::NoSpace)) {
            return result;
        }
        self.free_queued()?;
        self.metadata
            .lock()
            .change(&self.source, time, room, &mut change)
    }

    /// Makes the blocks free that the last checkpoints used.
    fn free_queued(&self) -> Result<()> {
        // The first checkpoint puts the last ones into the queue.
        for _ in 0..2 {
            self.commit(true)?;
        }
        Ok(())
    }
}

impl Metadata {
    fn node_in_memory(&self, place: u64) -> Option<&BtreeNode> {
        let changed = self.nodes.get(place);
        changed.or_else(|| self.frozen.as_ref()?.get()?.nodes.get(place))
    }

    /// The blocks that stay free for the next commit.
    fn keep(&self) -> u64 {
        COMMIT_BLOCKS.min(self.blocks / 16)
    }

    /// Whether a commit should come before the next change.
    fn is_full(&self) -> bool {
        self.nodes.len() >= MAX_BLOCKS
            || self.pending.runs().len() >= self.checkpoint.queue_entries / 2
    }

    /// Frees blocks. The ones that the last checkpoint has stay in use until the commit
    /// after the next one. There must be room in `pending`.
    fn free(&mut self, run: Run) {
        let mut start = run.start;
        while start < run.end() {
            let rest = Run {
                start,
                length: run.end() - start,
            };
            let fresh = self.fresh.parts(rest).next();
            match fresh {
                Some(part) if part.start == start => {
                    self.fresh.cut(part);
                    self.space.give(part);
                    start = part.end();
                }
                _ => {
                    let end = fresh.map_or(run.end(), |part| part.start);
                    self.pending.put(Run {
                        start,
                        length: end - start,
                    });
                    start = end;
                }
            }
        }
    }

    fn change<S: ReadAt, R>(
        &mut self,
        source: &S,
        time: u64,
        room: Room,
        run: &mut impl FnMut(&mut Change<'_, S>) -> Result<R>,
    ) -> Result<R> {
        self.free_removed();
        let keep = match room {
            Room::Free => self.keep(),
            Room::Reserve => self.keep() / 2,
        };
        let mut change = try_box_with(|| Change::new(self, source, keep))?;
        let result = run(&mut change)?;
        change.numbers.time = change.numbers.time.max(time);
        change.finish()?;
        Ok(result)
    }
}
