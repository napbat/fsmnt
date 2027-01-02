//! The state of a volume that all requests share, and the changes of one operation.
//!
//! The newest trees are in memory: the blocks that a transaction changed are in
//! [`Metadata::blocks`], and all other blocks come from the devices. An operation
//! changes this state at once. Before each step it notes how to go back, so an
//! operation that fails leaves no change. The way back needs no memory.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Deref;

use fsmnt_parser_core::memory::{Shared, try_box_with, try_push};
use spin::{Mutex, Once};

use super::commit::Frozen;
use super::device::{Blocks, Geometry};
use super::layout;
use super::refs::{Head, References};
use super::space::{Group, Space};
use super::superblock::Superblock;
use super::table::Table;
use crate::item::valid_filesystem_tree_id;
use crate::tree::BlockPointer;
use crate::{BtrfsError, BtrfsTimestamp, Result};

/// A block that does not change any more.
pub(super) type Block = Shared<Once<Vec<u8>>>;

/// The number of buffers that stay for the next operation.
const SPARE_BUFFERS: usize = 32;
/// The bytes of unchanged blocks that stay in memory.
const CACHE_BYTES: usize = 8 << 20;
/// The places for a block in the cache.
const WAYS: usize = 4;

/// A block of the running transaction. Only the writer knows it.
pub(super) struct Dirty {
    pub(super) data: Vec<u8>,
    /// Gets the data when the commit starts, so that this step cannot fail.
    pub(super) block: Block,
    /// The operation that can restore the block already.
    saved: u64,
}

pub(super) enum Entry {
    Dirty(Dirty),
    /// A commit writes the block now.
    Frozen(Block),
}

/// The bytes of a block, in the state or in the cache.
pub(super) enum BlockRef<'a> {
    Held(&'a [u8]),
    Shared(Block),
}

impl Deref for BlockRef<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Held(data) => data,
            Self::Shared(block) => block.get().map_or(&[], Vec::as_slice),
        }
    }
}

/// The newest root of a tree.
#[derive(Clone, Copy, Debug)]
pub(super) struct Root {
    pub(super) id: u64,
    /// The offset in the key of the root item.
    pub(super) key_offset: u64,
    pub(super) logical: u64,
    pub(super) generation: u64,
    pub(super) level: u8,
    /// The bytes of its blocks.
    pub(super) used: u64,
    pub(super) last_snapshot: u64,
    pub(super) is_read_only: bool,
    /// The next number for a new inode, if it is known.
    pub(super) next_inode: Option<u64>,
    /// Whether the root item is older than this.
    pub(super) is_changed: bool,
    /// The time of the last change of a file.
    pub(super) changed: Option<BtrfsTimestamp>,
}

impl Root {
    /// Whether a snapshot can share blocks of the tree.
    pub(super) const fn can_have_snapshots(&self) -> bool {
        valid_filesystem_tree_id(self.id)
    }

    pub(super) const fn pointer(&self) -> BlockPointer {
        BlockPointer {
            logical: self.logical,
            level: self.level,
            generation: Some(self.generation),
            first_key: None,
        }
    }
}

/// How to go back one step.
pub(super) enum Undo {
    /// A block had this content.
    Content {
        logical: u64,
        data: Vec<u8>,
    },
    /// The block is new.
    Added {
        logical: u64,
    },
    Removed {
        logical: u64,
        dirty: Dirty,
    },
    Root {
        index: usize,
        old: Root,
    },
    NewRoot,
    Head {
        index: usize,
        old: Head,
    },
    Count {
        index: usize,
        old: i64,
    },
    Taken {
        logical: u64,
        length: u64,
    },
    Given {
        logical: u64,
        length: u64,
    },
    Group {
        index: usize,
        old: GroupValues,
    },
    NewGroup,
    /// The superblock before a new chunk.
    Chunk {
        superblock: Superblock,
    },
}

/// The values of a group that change with its extents.
#[derive(Clone, Copy)]
pub(super) struct GroupValues {
    pub(super) used: u64,
    pub(super) is_dirty: bool,
    /// The number of free extents in the free-space tree.
    pub(super) extents: Option<u32>,
}

/// The blocks that no transaction changed, as far as memory has them.
pub(super) struct Cache(Vec<CacheSet>);

/// The blocks whose addresses have the same hash.
type CacheSet = Mutex<[Option<(u64, Block)>; WAYS]>;

impl Cache {
    fn new(node_size: usize) -> Result<Self> {
        let sets = (CACHE_BYTES / node_size / WAYS).next_power_of_two();
        let mut cache = Vec::new();
        cache.try_reserve_exact(sets)?;
        cache.resize_with(sets, Mutex::default);
        Ok(Self(cache))
    }

    fn set(&self, logical: u64) -> &CacheSet {
        let hash = logical.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        // The remainder fits, because it is smaller than the length.
        &self.0[usize::try_from(hash % self.0.len() as u64).unwrap_or(0)]
    }

    fn get(&self, logical: u64) -> Option<Block> {
        let mut set = self.set(logical).lock();
        let way = set
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|(other, _)| *other == logical))?;
        // The last one that a request used is the first one.
        set[..=way].rotate_right(1);
        set[0].as_ref().map(|(_, block)| block.clone())
    }

    pub(super) fn put(&self, logical: u64, block: Block) {
        let mut set = self.set(logical).lock();
        let way = set
            .iter()
            .position(|entry| entry.as_ref().is_none_or(|(other, _)| *other == logical))
            .unwrap_or(WAYS - 1);
        let old = set[way].replace((logical, block));
        set[..=way].rotate_right(1);
        drop(set);
        drop(old);
    }
}

/// How long the lists of extents were before an operation.
#[derive(Clone, Copy, Default)]
struct Marks {
    pinned: usize,
    dropped: usize,
}

/// What an operation needs from the devices before it can go on.
#[derive(Clone, Copy, Debug)]
pub(super) enum Missing {
    /// The map of a group.
    Group(usize),
    /// The root of a tree.
    Root(u64),
}

pub(super) struct Metadata {
    /// Why the running operation failed, if it can go on with that.
    pub(super) missing: Option<Missing>,
    /// The number of the running transaction.
    pub(super) generation: u64,
    /// Whether the running transaction has changes.
    pub(super) has_changes: bool,
    pub(super) blocks: Table<Entry>,
    /// The number of dirty blocks.
    pub(super) dirty: usize,
    pub(super) cache: Cache,
    pub(super) roots: Vec<Root>,
    pub(super) space: Space,
    pub(super) references: References,
    pub(super) superblock: Superblock,
    undo: Vec<Undo>,
    marks: Marks,
    /// The number of the last operation.
    operation: u64,
    spare: Vec<Vec<u8>>,
    /// The transaction that a commit writes, or failed to write.
    pub(super) frozen: Option<Shared<Once<Frozen>>>,
    /// The time of the last operation.
    pub(super) time: BtrfsTimestamp,
    pub(super) has_quotas: bool,
}

impl Metadata {
    pub(super) fn new(
        geometry: &Geometry,
        generation: u64,
        roots: Vec<Root>,
        superblock: Superblock,
    ) -> Result<Box<Self>> {
        let cache = Cache::new(geometry.node_size)?;
        let time = BtrfsTimestamp::new(0, 0).ok_or(BtrfsError::IntegerOverflow)?;
        Ok(try_box_with(|| Self {
            missing: None,
            generation,
            has_changes: false,
            blocks: Table::new(),
            dirty: 0,
            cache,
            roots,
            space: Space::new(),
            references: References::new(),
            superblock,
            undo: Vec::new(),
            marks: Marks::default(),
            operation: 1,
            spare: Vec::new(),
            frozen: None,
            time,
            has_quotas: false,
        })?)
    }

    pub(super) const fn view<'a>(&'a self, io: &'a dyn Blocks) -> View<'a> {
        View { io, state: self }
    }

    /// Runs `operation`: all of it, or nothing if it fails. It can run more than one
    /// time.
    pub(super) fn change<T>(
        &mut self,
        io: &dyn Blocks,
        time: BtrfsTimestamp,
        operation: impl Fn(&mut Change<'_>) -> Result<T>,
    ) -> Result<T> {
        loop {
            self.begin();
            let result = operation(&mut Change {
                io,
                state: self,
                time,
            });
            if result.is_ok() {
                self.accept();
                return result;
            }
            self.go_back(io);
            // The stack has more space here than in the middle of the operation.
            if !self.load_missing(io)? {
                return result;
            }
        }
    }

    /// Reads what the last operation needed. Returns `false` if there is nothing.
    #[inline(never)]
    fn load_missing(&mut self, io: &dyn Blocks) -> Result<bool> {
        match self.missing.take() {
            Some(Missing::Group(index)) => self.load_group(io, index)?,
            Some(Missing::Root(tree)) => {
                let Some(root) = self.view(io).read_root(tree)? else {
                    return Ok(false);
                };
                try_push(&mut self.roots, root)?;
            }
            None => return Ok(false),
        }
        Ok(true)
    }

    fn begin(&mut self) {
        self.operation += 1;
        self.missing = None;
        self.marks = Marks {
            pinned: self.space.pinned.len(),
            dropped: self.space.dropped.len(),
        };
    }

    #[inline(never)]
    fn accept(&mut self) {
        while let Some(undo) = self.undo.pop() {
            self.has_changes |= matches!(undo, Undo::Content { .. } | Undo::Added { .. });
            if let Undo::Content { data, .. }
            | Undo::Removed {
                dirty: Dirty { data, .. },
                ..
            } = undo
            {
                self.keep_buffer(data);
            }
        }
    }

    /// Keeps a buffer for the next block.
    fn keep_buffer(&mut self, data: Vec<u8>) {
        if self.spare.len() < SPARE_BUFFERS && self.spare.try_reserve(1).is_ok() {
            self.spare.push(data);
        }
    }

    #[inline(never)]
    fn go_back(&mut self, io: &dyn Blocks) {
        while let Some(undo) = self.undo.pop() {
            match undo {
                Undo::Content { logical, data } => {
                    if let Some(Entry::Dirty(dirty)) = self.blocks.get_mut(logical) {
                        let new = core::mem::replace(&mut dirty.data, data);
                        self.keep_buffer(new);
                    }
                }
                Undo::Added { logical } => {
                    if let Some(Entry::Dirty(dirty)) = self.blocks.remove(logical) {
                        self.keep_buffer(dirty.data);
                    }
                    self.dirty -= 1;
                }
                Undo::Removed { logical, dirty } => {
                    self.blocks.put(logical, Entry::Dirty(dirty));
                    self.dirty += 1;
                }
                Undo::Root { index, old } => self.roots[index] = old,
                Undo::NewRoot => {
                    self.roots.pop();
                }
                Undo::Head { index, old } => self.references.restore_head(index, old),
                Undo::Count { index, old } => self.references.restore_count(index, old),
                Undo::Taken { logical, length } => self.space.give(logical, length),
                Undo::Given { logical, length } => self.space.take(logical, length),
                Undo::Group { index, old } => self.space.groups[index].set_values(old),
                Undo::NewGroup => {
                    self.space.pop();
                }
                Undo::Chunk { superblock } => {
                    self.superblock = superblock;
                    io.remove_last_chunk();
                }
            }
        }
        self.space.pinned.truncate(self.marks.pinned);
        self.space.dropped.truncate(self.marks.dropped);
        self.space.changes.clear();
    }
}

/// The state for a request that only reads.
#[derive(Clone, Copy)]
pub(super) struct View<'a> {
    pub(super) io: &'a dyn Blocks,
    pub(super) state: &'a Metadata,
}

impl<'a> View<'a> {
    /// Finds a block in memory, or reads it.
    pub(super) fn block(self, pointer: &BlockPointer, tree: u64) -> Result<BlockRef<'a>> {
        match self.held_block(pointer)? {
            Some(block) => Ok(block),
            None => self.read_block(pointer, tree),
        }
    }

    #[inline(never)]
    fn held_block(self, pointer: &BlockPointer) -> Result<Option<BlockRef<'a>>> {
        let logical = pointer.logical;
        let block = match self.state.blocks.get(logical) {
            Some(Entry::Dirty(dirty)) => BlockRef::Held(&dirty.data),
            Some(Entry::Frozen(block)) => BlockRef::Shared(block.clone()),
            None => {
                let block = self.state.cache.get(logical).map(BlockRef::Shared);
                return Ok(block.filter(|block| is_wanted(block, pointer)));
            }
        };
        // The trees are in memory, so only a damaged pointer gets here.
        if is_wanted(&block, pointer) {
            Ok(Some(block))
        } else {
            Err(BtrfsError::MalformedTreeBlock { logical })
        }
    }

    #[inline(never)]
    fn read_block(self, pointer: &BlockPointer, tree: u64) -> Result<BlockRef<'a>> {
        let data = self.io.read_block(pointer, tree)?;
        let block = Shared::try_new(Once::initialized(data))?;
        self.state.cache.put(pointer.logical, block.clone());
        Ok(BlockRef::Shared(block))
    }
}

fn is_wanted(block: &[u8], pointer: &BlockPointer) -> bool {
    !block.is_empty()
        && layout::level(block) == pointer.level
        && pointer
            .generation
            .is_none_or(|generation| generation == layout::generation(block))
}

/// One operation that changes the state.
pub(super) struct Change<'a> {
    pub(super) io: &'a dyn Blocks,
    pub(super) state: &'a mut Metadata,
    pub(super) time: BtrfsTimestamp,
}

impl<'a> Change<'a> {
    pub(super) fn view(&self) -> View<'_> {
        View {
            io: self.io,
            state: self.state,
        }
    }

    pub(super) fn geometry(&self) -> &'a Geometry {
        self.io.geometry()
    }

    pub(super) fn note(&mut self, undo: Undo) -> Result<()> {
        Ok(try_push(&mut self.state.undo, undo)?)
    }

    /// Returns a buffer for a block. It can have any content.
    pub(super) fn buffer(&mut self) -> Result<Vec<u8>> {
        if let Some(buffer) = self.state.spare.pop() {
            return Ok(buffer);
        }
        Ok(fsmnt_parser_core::memory::try_zeroed(
            self.geometry().node_size,
        )?)
    }

    /// Returns a dirty block to change it.
    pub(super) fn modify(&mut self, logical: u64) -> Result<&mut [u8]> {
        let operation = self.state.operation;
        let missing = BtrfsError::MalformedTreeBlock { logical };
        let Some(Entry::Dirty(dirty)) = self.state.blocks.get(logical) else {
            return Err(missing);
        };
        if dirty.saved != operation {
            let mut data = match self.state.spare.pop() {
                Some(buffer) => buffer,
                None => fsmnt_parser_core::memory::try_zeroed(dirty.data.len())?,
            };
            data.copy_from_slice(&dirty.data);
            try_push(&mut self.state.undo, Undo::Content { logical, data })?;
        }
        match self.state.blocks.get_mut(logical) {
            Some(Entry::Dirty(dirty)) => {
                dirty.saved = operation;
                Ok(&mut dirty.data)
            }
            _ => Err(missing),
        }
    }

    /// Takes the content of a dirty block, to change it together with another one.
    /// [`put_back`](Self::put_back) must come before anything that can fail.
    pub(super) fn take_content(&mut self, logical: u64) -> Result<Vec<u8>> {
        self.modify(logical)?;
        match self.state.blocks.get_mut(logical) {
            Some(Entry::Dirty(dirty)) => Ok(core::mem::take(&mut dirty.data)),
            _ => Err(BtrfsError::MalformedTreeBlock { logical }),
        }
    }

    pub(super) fn put_back(&mut self, logical: u64, data: Vec<u8>) {
        if let Some(Entry::Dirty(dirty)) = self.state.blocks.get_mut(logical) {
            dirty.data = data;
        }
    }

    /// Adds a block to the running transaction.
    pub(super) fn add_block(&mut self, logical: u64, data: Vec<u8>) -> Result<()> {
        let block = Shared::try_new(Once::new())?;
        self.state.blocks.reserve()?;
        self.note(Undo::Added { logical })?;
        let saved = self.state.operation;
        self.state
            .blocks
            .put(logical, Entry::Dirty(Dirty { data, block, saved }));
        self.state.dirty += 1;
        Ok(())
    }

    /// Forgets a dirty block.
    pub(super) fn remove_block(&mut self, logical: u64) -> Result<()> {
        self.state.undo.try_reserve(1)?;
        if let Some(Entry::Dirty(dirty)) = self.state.blocks.remove(logical) {
            self.state.undo.push(Undo::Removed { logical, dirty });
            self.state.dirty -= 1;
        }
        Ok(())
    }

    pub(super) fn is_dirty(&self, logical: u64) -> bool {
        matches!(self.state.blocks.get(logical), Some(Entry::Dirty(_)))
    }

    /// Changes the values of a root.
    pub(super) fn change_root(&mut self, index: usize, edit: impl FnOnce(&mut Root)) -> Result<()> {
        let old = self.state.roots[index];
        self.note(Undo::Root { index, old })?;
        edit(&mut self.state.roots[index]);
        Ok(())
    }

    /// Changes the values of a group.
    pub(super) fn change_group(
        &mut self,
        index: usize,
        edit: impl FnOnce(&mut Group),
    ) -> Result<()> {
        let old = self.state.space.groups[index].values();
        self.note(Undo::Group { index, old })?;
        edit(&mut self.state.space.groups[index]);
        Ok(())
    }
}
