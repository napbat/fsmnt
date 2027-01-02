//! Open files and their data.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;

use fsmnt_parser_core::memory::{Shared, Spare, try_zeroed};
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::RwLock;

use super::change::{Blocks, Change, View};
use super::commit::store_inode_tree;
use super::space::{Run, push_block};
use super::tree::{Cursor, capacity, locate, read, visit};
use super::{Geometry, Metadata, Qnx6Writer};
use crate::inode::{Qnx6FileType, Qnx6Inode, STATUS_ALLOCATED, STATUS_CREATED};
use crate::io::{ReadAt, WriteAt};
use crate::superblock::QNX6_MAX_LEVELS;
use crate::tree::TreeDescriptor;
use crate::{Qnx6Error, Result};

/// An open file or directory of a [`Qnx6Writer`].
///
/// The handle stays valid after a move, and after the file is removed. The blocks of a
/// removed file become free when its last handle is gone. After a stop of the system,
/// the next snapshot has no trace of such a file.
#[derive(Clone, Debug)]
pub struct Qnx6Handle(OpenFile<Node>);

/// An object of a [`Qnx6Writer`]: a path, or something open.
///
/// An open file can have another name by now, so use the handle if there is one. A path
/// names a symbolic link itself, and not its target.
#[derive(Clone, Copy, Debug)]
pub enum Qnx6Object<'a> {
    /// A path from the root directory.
    Path(&'a [u8]),
    /// An open file or directory.
    Handle(&'a Qnx6Handle),
}

impl<'a> From<&'a [u8]> for Qnx6Object<'a> {
    fn from(path: &'a [u8]) -> Self {
        Self::Path(path)
    }
}

impl<'a, const LENGTH: usize> From<&'a [u8; LENGTH]> for Qnx6Object<'a> {
    fn from(path: &'a [u8; LENGTH]) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a Qnx6Handle> for Qnx6Object<'a> {
    fn from(handle: &'a Qnx6Handle) -> Self {
        Self::Handle(handle)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Life {
    /// The file does not exist yet.
    New,
    Present,
    /// The file has no name, and its inode is free.
    Removed,
    /// The same, and its blocks are free too.
    Closed,
}

#[derive(Clone, Copy)]
struct State {
    life: Life,
    number: u32,
    kind: Qnx6FileType,
    tree: TreeDescriptor,
}

/// An open file or directory, which all its handles share.
///
/// Only a request that has the lock of the metadata alone changes the state.
pub(super) struct Node {
    /// One write at a time has it, until its bytes are in the file.
    writes: Lock<()>,
    /// A request shares it while it reads blocks of the file. To take blocks from the
    /// file, a request has it alone.
    content: Lock<()>,
    state: RwLock<State>,
    /// The indirect blocks that the last reads used.
    cursors: Spare<Box<Cursor>>,
}

impl Node {
    fn new(locks: Locks, state: State) -> Result<Self> {
        Ok(Self {
            writes: Lock::new(locks, LockRank::File, ())?,
            content: Lock::new(locks, LockRank::FileGrowth, ())?,
            state: RwLock::new(state),
            cursors: Spare::new(),
        })
    }

    fn state(&self) -> Result<State> {
        let state = *self.state.read();
        match state.life {
            Life::Present | Life::Removed => Ok(state),
            Life::New | Life::Closed => Err(Qnx6Error::UnknownHandle),
        }
    }

    fn is(&self, life: Life) -> bool {
        self.state.read().life == life
    }

    fn is_present(&self, number: u32) -> bool {
        let state = self.state.read();
        state.life == Life::Present && state.number == number
    }

    /// Stores the blocks of the file. The caller has `content` alone.
    fn set_tree(&self, tree: TreeDescriptor) {
        self.state.write().tree = tree;
        self.cursors.clear();
    }
}

/// Blocks that a request took for its data. Without a place in a file, they are free
/// again at the drop.
struct Reserved<'w> {
    metadata: &'w Lock<Metadata>,
    runs: Vec<Run>,
}

impl Reserved<'_> {
    fn count(&self) -> u32 {
        self.runs.iter().map(|run| run.length).sum()
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.runs.is_empty() {
            let mut metadata = self.metadata.lock();
            for run in &self.runs {
                metadata.space.release(*run);
            }
        }
    }
}

/// A write to one file, in bytes.
struct Write<'d> {
    /// The end of the file before the write.
    size: u64,
    offset: u64,
    data: &'d [u8],
    /// The first block with new content. Between the old end and `offset` are zeros.
    first: u64,
}

impl Write<'_> {
    fn end(&self) -> u64 {
        self.offset + self.data.len() as u64
    }
}

impl<S: WriteAt> Qnx6Writer<S> {
    /// Opens a file or directory. A symbolic link opens itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open(&self, path: &[u8]) -> Result<Qnx6Handle> {
        self.view(|view| {
            let inode = view.resolve(path)?;
            let state = State {
                life: Life::Present,
                number: inode.number(),
                kind: inode.file_type(),
                tree: *inode.tree(),
            };
            let node = Shared::try_new(Node::new(view.metadata.locks, state)?)?;
            let is_same = |node: &Node| node.is_present(inode.number());
            let files = &view.metadata.files;
            let file = files.open(node, is_same, |node| node.is(Life::Removed))?;
            Ok(Qnx6Handle(file))
        })
    }

    /// Makes a handle for [`create_at`](Self::create_at).
    ///
    /// # Errors
    ///
    /// Returns an error without memory or a lock for it.
    pub fn new_handle(&self) -> Result<Qnx6Handle> {
        self.view(|view| {
            let state = State {
                life: Life::New,
                number: 0,
                kind: Qnx6FileType::Regular,
                tree: TreeDescriptor::EMPTY,
            };
            let node = Shared::try_new(Node::new(view.metadata.locks, state)?)?;
            let files = &view.metadata.files;
            let file = files.open(node, |_| false, |node| node.is(Life::Removed))?;
            Ok(Qnx6Handle(file))
        })
    }

    pub(super) fn node<'h>(&self, handle: &'h Qnx6Handle) -> Result<&'h Node> {
        self.owner.get(&handle.0).ok_or(Qnx6Error::UnknownHandle)
    }

    /// Returns the inode of an open object that still has a name.
    pub(super) fn number_of(&self, handle: &Qnx6Handle) -> Result<u32> {
        let state = self.node(handle)?.state()?;
        if state.life == Life::Present {
            Ok(state.number)
        } else {
            Err(Qnx6Error::NotFound)
        }
    }

    /// Checks that a handle can become a new file.
    pub(super) fn check_new(&self, handle: &Qnx6Handle) -> Result<()> {
        if self.node(handle)?.is(Life::New) {
            Ok(())
        } else {
            Err(Qnx6Error::UnknownHandle)
        }
    }

    fn file_node<'h>(&self, handle: &'h Qnx6Handle) -> Result<&'h Node> {
        let node = self.node(handle)?;
        let state = node.state()?;
        if state.kind.is_regular() {
            Ok(node)
        } else {
            Err(Qnx6Error::NotAFile(state.number))
        }
    }

    /// Returns the size of an open file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &Qnx6Handle) -> Result<u64> {
        Ok(self.node(handle)?.state()?.tree.size)
    }

    /// Reads from an open file, and returns the number of bytes. The content of a
    /// symbolic link is its target. The number is smaller
    /// than the buffer only at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns an error for a directory, for a handle of another volume, and if the data
    /// cannot be read.
    pub fn read(&self, handle: &Qnx6Handle, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let node = self.node(handle)?;
        let _content = node.content.share();
        let State {
            kind, tree, number, ..
        } = node.state()?;
        if kind.is_directory() {
            return Err(Qnx6Error::NotAFile(number));
        }
        let rest = tree.size.saturating_sub(offset);
        let length = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
        let buffer = &mut buffer[..length];
        if kind.is_symbolic_link() {
            // The target is metadata, so it can be in memory only.
            self.view(|view| read(view, &tree, offset, buffer, &mut *Cursor::try_new()?))?;
        } else {
            self.read_data(node, &tree, offset, buffer)?;
        }
        Ok(length)
    }

    /// Reads bytes before the end of a file, whose blocks must stay until the return.
    fn read_data(
        &self,
        node: &Node,
        tree: &TreeDescriptor,
        mut offset: u64,
        mut output: &mut [u8],
    ) -> Result<()> {
        if output.is_empty() {
            return Ok(());
        }
        let mut cursor = match node.cursors.take() {
            Some(cursor) => cursor,
            None => Cursor::try_new()?,
        };
        let block_size = u64::from(self.geometry.block_size);
        while !output.is_empty() {
            let within = offset % block_size;
            let wanted = (within + output.len() as u64).div_ceil(block_size);
            let (block, count) =
                self.view(|view| find_run(view, tree, offset / block_size, wanted, &mut cursor))?;
            let length = u64::from(count) * block_size - within;
            let length =
                usize::try_from(length).map_or(output.len(), |length| length.min(output.len()));
            let (now, later) = output.split_at_mut(length);
            match block {
                Some(block) => {
                    let place = self.geometry.offset(block) + within;
                    self.source.read_exact_at(place, now)?;
                }
                None => now.fill(0),
            }
            offset += length as u64;
            output = later;
        }
        node.cursors.put(cursor);
        Ok(())
    }

    /// Writes `data` to an open file at `offset`, and returns the number of bytes. It is
    /// smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end fills the space in between with zeros. A failed write does
    /// not change the file. `time` becomes the time of the change, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::DiskFull`] or [`Qnx6Error::FileTooLarge`] if the file cannot
    /// have the data, and an error if the handle is not an open file of this volume or if
    /// the source fails.
    pub fn write(&self, handle: &Qnx6Handle, offset: u64, data: &[u8], time: u32) -> Result<usize> {
        let node = self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        self.check_size(offset, data.len())?;
        let _writes = node.writes.lock();
        self.store(node, offset, data, time)
    }

    /// Cuts an open file to `size` bytes, or extends it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size(&self, handle: &Qnx6Handle, size: u64, time: u32) -> Result<()> {
        let node = self.file_node(handle)?;
        self.check_size(size, 0)?;
        let _writes = node.writes.lock();
        if size > node.state()?.tree.size {
            self.store(node, size, &[], time)?;
            return Ok(());
        }
        let _content = node.content.lock();
        let keep = size.div_ceil(u64::from(self.geometry.block_size));
        let tree = self.change(time, |change| {
            // Another request can have removed the file in between.
            let state = node.state()?;
            let mut tree = state.tree;
            change.cut(&mut tree, keep)?;
            tree.size = size;
            change.store_file(&state, &tree, time)?;
            Ok(tree)
        })?;
        node.set_tree(tree);
        Ok(())
    }

    fn check_size(&self, offset: u64, length: usize) -> Result<()> {
        let maximum = capacity(self.geometry.fan_out(), QNX6_MAX_LEVELS);
        let end = offset.checked_add(length as u64);
        match end {
            Some(end) if end.div_ceil(self.geometry.block_size.into()) <= maximum => Ok(()),
            _ => Err(Qnx6Error::FileTooLarge),
        }
    }

    /// Writes zeros from the end of the file to `offset`, and then `data`. The caller
    /// has the writes of the file alone.
    fn store(&self, node: &Node, offset: u64, data: &[u8], time: u32) -> Result<usize> {
        let block_size = u64::from(self.geometry.block_size);
        let state = node.state()?;
        let size = state.tree.size;
        let first = size.min(offset) / block_size;
        let mut write = Write {
            size,
            offset,
            data,
            first,
        };
        let count = write.end().div_ceil(block_size) - first;
        let count = u32::try_from(count).map_err(|_| Qnx6Error::DiskFull)?;
        // The blocks for the first byte of the data, or else all blocks.
        let least = if data.is_empty() {
            count.into()
        } else {
            offset / block_size - first + 1
        };
        let grows = write.end().div_ceil(block_size) > size.div_ceil(block_size);
        let mut reserved = self.reserve(count, least, grows)?;
        let space = (first + u64::from(reserved.count())) * block_size;
        if space < write.end() {
            let length = usize::try_from(space - offset).map_err(|_| Qnx6Error::DiskFull)?;
            write.data = &data[..length];
        }
        self.write_data(node, &state.tree, &write, &reserved.runs)?;

        let _content = node.content.lock();
        // The state can be another one now: another request removed the file.
        let tree = self.change(time, |change| {
            let state = node.state()?;
            let mut tree = state.tree;
            if state.life == Life::Removed {
                change.hide();
            }
            change.adopt(&reserved.runs)?;
            change.set_blocks(&mut tree, first, &reserved.runs)?;
            tree.size = size.max(write.end());
            change.store_file(&state, &tree, time)?;
            Ok(tree)
        })?;
        reserved.runs.clear();
        node.set_tree(tree);
        Ok(write.data.len())
    }

    /// Takes `count` blocks, or at least `least` if the volume is full.
    fn reserve(&self, count: u32, least: u64, grows: bool) -> Result<Reserved<'_>> {
        let mut reserved = Reserved {
            metadata: &self.metadata,
            runs: Vec::new(),
        };
        let mut take = |is_last: bool| {
            let mut metadata = self.metadata.lock();
            metadata.free_removed(&self.source);
            let keep = if grows {
                metadata.reserve
            } else {
                metadata.reserve / 2
            };
            let free = metadata.space.free().saturating_sub(keep);
            if free < count && (!is_last || u64::from(free) < least) {
                return Err(Qnx6Error::DiskFull);
            }
            let result = metadata.space.allocate(count.min(free), &mut reserved.runs);
            drop(metadata);
            result
        };
        if let Err(error) = take(false) {
            if !matches!(error, Qnx6Error::DiskFull) {
                return Err(error);
            }
            // The last snapshot can have blocks that the next one does not need.
            self.flush()?;
            take(true)?;
        }
        Ok(reserved)
    }

    /// Writes the new content to the blocks of `runs`.
    fn write_data(
        &self,
        node: &Node,
        tree: &TreeDescriptor,
        write: &Write<'_>,
        runs: &[Run],
    ) -> Result<()> {
        const ZEROS: &[u8] = &[0; 4096];
        let block_size = u64::from(self.geometry.block_size);
        let mut start = write.first * block_size;
        let mut buffer = Vec::new();
        for run in runs {
            let mut block = run.start;
            while block < run.start + run.length && start < write.end() {
                let place = self.geometry.offset(block);
                let after = start + block_size;
                let blocks = if start >= write.offset && after <= write.end() {
                    let left = u64::from(run.start + run.length - block);
                    let blocks = ((write.end() - start) / block_size).min(left);
                    let from = position(start - write.offset)?;
                    let length = position(blocks * block_size)?;
                    let data = &write.data[from..from + length];
                    self.source.write_all_at(place, data)?;
                    blocks
                } else if start >= write.size && after <= write.offset {
                    let zeros = &ZEROS[..self.geometry.size()];
                    self.source.write_all_at(place, zeros)?;
                    1
                } else {
                    buffer.clear();
                    if buffer.capacity() == 0 {
                        buffer = try_zeroed(self.geometry.size())?;
                    }
                    buffer.resize(self.geometry.size(), 0);
                    self.mix(node, tree, write, start, &mut buffer)?;
                    self.source.write_all_at(place, &buffer)?;
                    1
                };
                start += blocks * block_size;
                block += u32::try_from(blocks).map_err(|_| Qnx6Error::DiskFull)?;
            }
        }
        Ok(())
    }

    /// Fills a block of zeros, which starts at `start` of the file, with the old and the
    /// new bytes.
    fn mix(
        &self,
        node: &Node,
        tree: &TreeDescriptor,
        write: &Write<'_>,
        start: u64,
        block: &mut [u8],
    ) -> Result<()> {
        let after = start + block.len() as u64;
        if start < write.size {
            let length = position(write.size.min(after) - start)?;
            self.read_data(node, tree, start, &mut block[..length])?;
        }
        let (from, to) = (write.offset.max(start), write.end().min(after));
        if from < to {
            let data = &write.data[position(from - write.offset)?..position(to - write.offset)?];
            block[position(from - start)?..position(to - start)?].copy_from_slice(data);
        }
        Ok(())
    }

    /// Returns the target of a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::InvalidLinkTarget`] if the object is no symbolic link or has
    /// no valid target, and an error if the object cannot be read.
    pub fn read_link<'a>(&self, object: impl Into<Qnx6Object<'a>>) -> Result<Vec<u8>> {
        let object = object.into();
        self.view(|view| {
            let inode = self.find_in(view, object)?;
            let length = usize::try_from(inode.size()).unwrap_or(usize::MAX);
            if !inode.file_type().is_symbolic_link() || length > super::namespace::MAX_TARGET {
                return Err(Qnx6Error::InvalidLinkTarget);
            }
            let mut target = try_zeroed(length)?;
            let mut cursor = Cursor::try_new()?;
            read(view, inode.tree(), 0, &mut target, &mut cursor)?;
            Ok(target)
        })
    }
}

/// An offset in the data of a request.
fn position(offset: u64) -> Result<usize> {
    usize::try_from(offset).map_err(|_| Qnx6Error::FileTooLarge)
}

/// Returns the block at `index` of a file, and how many blocks follow it on the source,
/// with itself and at most `wanted`. A run of holes has no block.
fn find_run(
    blocks: &impl Blocks,
    tree: &TreeDescriptor,
    index: u64,
    wanted: u64,
    cursor: &mut Cursor,
) -> Result<(Option<u32>, u32)> {
    let first = locate(blocks, tree, index, cursor)?;
    let mut count = 1;
    while u64::from(count) < wanted
        && locate(blocks, tree, index + u64::from(count), cursor)?
            == first.map(|first| first + count)
    {
        count += 1;
    }
    Ok((first, count))
}

/// Lists the blocks of a file.
fn blocks_of<S: ReadAt>(view: &mut View<'_, S>, tree: &TreeDescriptor) -> Result<Vec<Run>> {
    let mut runs = Vec::new();
    visit(view, tree, |_, block| push_block(&mut runs, block))?;
    Ok(runs)
}

impl Metadata {
    /// Frees the blocks of the removed files without a handle.
    pub(super) fn free_removed<S: ReadAt>(&mut self, source: &S) {
        loop {
            let found = Cell::new(None);
            self.files.for_each(|node, is_open| {
                if !is_open && found.get().is_none() && node.is(Life::Removed) {
                    let mut state = node.state.write();
                    state.life = Life::Closed;
                    found.set(Some(state.tree));
                }
            });
            let Some(tree) = found.get() else {
                return;
            };
            let mut view = View {
                metadata: self,
                source,
            };
            // After an error, the blocks stay out of use until the next open. The
            // snapshots have them as free.
            if let Ok(runs) = blocks_of(&mut view, &tree) {
                for run in runs {
                    self.space.release(run);
                }
                self.forget_free_blocks();
            }
        }
    }

    /// Tells whether an object has a handle.
    pub(super) fn is_open(&self, number: u32) -> bool {
        let found = Cell::new(false);
        self.files.for_each(|node, is_open| {
            if is_open && node.is_present(number) {
                found.set(true);
            }
        });
        found.get()
    }

    /// Tells the handles of an object that it is removed.
    pub(super) fn note_removed(&self, number: u32, has_blocks: bool) {
        self.files.for_each(|node, _| {
            if node.is_present(number) {
                node.state.write().life = if has_blocks {
                    Life::Removed
                } else {
                    Life::Closed
                };
            }
        });
    }

    /// Gives a handle its new file.
    pub(super) fn note_created(&self, handle: &Qnx6Handle, number: u32) {
        if let Some(node) = self.files.get(&handle.0) {
            let mut state = node.state.write();
            state.life = Life::Present;
            state.number = number;
        }
    }
}

impl<S: ReadAt> Change<'_, S> {
    /// Stores the blocks and the size of an object in its inode.
    pub(super) fn store_tree(&mut self, number: u32, tree: &TreeDescriptor) -> Result<()> {
        let order = self.geometry().order;
        store_inode_tree(tree, self.inode_bytes(number)?, order);
        Ok(())
    }

    /// Stores the new content of a file. A removed file has no inode.
    fn store_file(&mut self, state: &State, tree: &TreeDescriptor, time: u32) -> Result<()> {
        if state.life != Life::Present {
            self.hide();
            return Ok(());
        }
        let Geometry { order, .. } = self.geometry();
        let record = self.inode_bytes(state.number)?;
        store_inode_tree(tree, record, order);
        order.write_u32(record, 20, time);
        order.write_u32(record, 28, time);
        record[101] |= STATUS_ALLOCATED | STATUS_CREATED;
        Ok(())
    }

    /// Takes the blocks of an object without a name. If it has a handle, they stay until
    /// the handle is gone, and the result is `true`.
    pub(super) fn release_blocks(&mut self, inode: &Qnx6Inode) -> Result<bool> {
        let is_open = self.metadata.is_open(inode.number());
        visit(self, inode.tree(), |change, block| {
            if is_open {
                change.retire(block)
            } else {
                change.free(block)
            }
        })?;
        Ok(is_open)
    }
}
