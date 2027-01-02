//! Open files and their data.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;

use fsmnt_parser_core::memory::{Shared, try_push, try_to_vec, try_zeroed};
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::RwLock;

use super::change::Change;
use super::extent::{Extent, extents_of, replaced};
use super::namespace::Lookup;
use super::record::{InodeRecord, Stream};
use super::runs::Run;
use super::{ApfsWriter, Metadata, Room};
use crate::error::{ApfsError, Result};
use crate::inode::{FileType, InodeFlags};
use crate::io::{ReadAt, WriteAt};

/// An open file or directory of an [`ApfsWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The blocks of a
/// removed file become free when its last handle is gone. After a stop of the system,
/// the next checkpoint has no trace of such a file.
#[derive(Clone, Debug)]
pub struct ApfsHandle(pub(super) OpenFile<Node>);

/// An object of an [`ApfsWriter`]: a path, or something open.
///
/// An open file can have another name by now, so use the handle if there is one. A path
/// names a symbolic link itself, and not its target.
#[derive(Clone, Copy, Debug)]
pub enum ApfsObject<'a> {
    /// A path from the root directory.
    Path(&'a str),
    /// An open file or directory.
    Handle(&'a ApfsHandle),
}

impl<'a> From<&'a str> for ApfsObject<'a> {
    fn from(path: &'a str) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a ApfsHandle> for ApfsObject<'a> {
    fn from(handle: &'a ApfsHandle) -> Self {
        Self::Handle(handle)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Life {
    /// The file does not exist yet.
    New,
    Present,
    /// The file has no name and no inode.
    Removed,
    /// The same, and its blocks are free too.
    Closed,
}

#[derive(Clone, Debug)]
struct State {
    life: Life,
    number: u64,
    kind: FileType,
    size: u64,
    extents: Shared<Vec<Extent>>,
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
}

impl Node {
    fn new(locks: Locks, state: State) -> Result<Self> {
        Ok(Self {
            writes: Lock::new(locks, LockRank::File, ())?,
            content: Lock::new(locks, LockRank::FileGrowth, ())?,
            state: RwLock::new(state),
        })
    }

    fn state(&self) -> Result<State> {
        let state = self.state.read().clone();
        match state.life {
            Life::Present | Life::Removed => Ok(state),
            Life::New | Life::Closed => Err(ApfsError::UnknownHandle),
        }
    }

    /// Stores the new content of the file. The caller has `content` alone.
    fn set_content(&self, size: u64, extents: Shared<Vec<Extent>>) {
        let mut state = self.state.write();
        state.size = size;
        state.extents = extents;
    }

    fn is(&self, life: Life) -> bool {
        self.state.read().life == life
    }

    fn is_present(&self, number: u64) -> bool {
        let state = self.state.read();
        state.life == Life::Present && state.number == number
    }
}

/// Blocks that a request took for its data. Without a place in a file, they are free
/// again at the drop.
struct Reserved<'w> {
    metadata: &'w Lock<Box<Metadata>>,
    runs: Vec<Run>,
}

impl Reserved<'_> {
    fn count(&self) -> u64 {
        self.runs.iter().map(|run| run.length).sum()
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.runs.is_empty() {
            let mut metadata = self.metadata.lock();
            metadata.reserved_runs -= self.runs.len();
            for run in &self.runs {
                metadata.reserved.cut(*run);
                metadata.space.give(*run);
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
    /// The block with the old end of the file, if it is before the data. The rest of it
    /// must have zeros.
    tail: Option<u64>,
    /// The first block with data.
    first: u64,
}

/// Data that is on the source, and not in its file yet.
struct Written<'w> {
    write: Write<'w>,
    reserved: Reserved<'w>,
    extents: Vec<Extent>,
}

impl Write<'_> {
    fn end(&self) -> u64 {
        self.offset + self.data.len() as u64
    }

    /// The block of the file for the new block with the number `count`.
    fn index(&self, count: u64) -> u64 {
        match self.tail {
            Some(tail) if count == 0 => tail,
            Some(_) => self.first + count - 1,
            None => self.first + count,
        }
    }
}

const fn corrupt(reason: &'static str) -> ApfsError {
    ApfsError::Malformed {
        structure: "j_inode_val_t",
        reason,
    }
}

impl<S: WriteAt> ApfsWriter<S> {
    /// Opens a file or directory. A symbolic link opens itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open(&self, path: &str) -> Result<ApfsHandle> {
        self.view(|view| {
            let (number, inode) = view.resolve(path)?;
            let extents = if inode.size()?.is_some() {
                extents_of(view, inode.stream_id())?
            } else {
                Vec::new()
            };
            let state = State {
                life: Life::Present,
                number,
                kind: inode.kind(),
                size: inode.size()?.unwrap_or(0),
                extents: Shared::try_new(extents)?,
            };
            let node = Shared::try_new(Node::new(view.metadata.locks, state)?)?;
            let is_same = |node: &Node| node.is_present(number);
            let files = &view.metadata.files;
            let file = files.open(node, is_same, |node| node.is(Life::Removed))?;
            Ok(ApfsHandle(file))
        })
    }

    /// Makes a handle for [`create_at`](Self::create_at).
    ///
    /// # Errors
    ///
    /// Returns an error without memory or a lock for it.
    pub fn new_handle(&self) -> Result<ApfsHandle> {
        self.view(|view| {
            let state = State {
                life: Life::New,
                number: 0,
                kind: FileType::Regular,
                size: 0,
                extents: Shared::try_new(Vec::new())?,
            };
            let node = Shared::try_new(Node::new(view.metadata.locks, state)?)?;
            let files = &view.metadata.files;
            let file = files.open(node, |_| false, |node| node.is(Life::Removed))?;
            Ok(ApfsHandle(file))
        })
    }

    fn node<'h>(&self, handle: &'h ApfsHandle) -> Result<&'h Node> {
        self.owner.get(&handle.0).ok_or(ApfsError::UnknownHandle)
    }

    /// Returns the inode of an open object that still has a name.
    pub(super) fn number_of(&self, handle: &ApfsHandle) -> Result<u64> {
        let state = self.node(handle)?.state()?;
        if state.life == Life::Present {
            Ok(state.number)
        } else {
            Err(ApfsError::NotFound { what: "file" })
        }
    }

    /// Checks that a handle can become a new file.
    pub(super) fn check_new(&self, handle: &ApfsHandle) -> Result<()> {
        if self.node(handle)?.is(Life::New) {
            Ok(())
        } else {
            Err(ApfsError::UnknownHandle)
        }
    }

    fn file_node<'h>(&self, handle: &'h ApfsHandle) -> Result<&'h Node> {
        let node = self.node(handle)?;
        if node.state()?.kind == FileType::Regular {
            Ok(node)
        } else {
            Err(ApfsError::NotAFile)
        }
    }

    /// Returns the size of an open file.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &ApfsHandle) -> Result<u64> {
        Ok(self.node(handle)?.state()?.size)
    }

    /// Reads from an open file, and returns the number of bytes. It is smaller than the
    /// buffer only at the end of the file. This gives the bytes that the volume has, also
    /// for a file that macOS compressed.
    ///
    /// # Errors
    ///
    /// Returns an error for a directory, for a handle of another volume, and if the data
    /// cannot be read.
    pub fn read(&self, handle: &ApfsHandle, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let node = self.node(handle)?;
        let _content = node.content.share();
        let state = node.state()?;
        if state.kind == FileType::Directory {
            return Err(ApfsError::NotAFile);
        }
        let rest = state.size.saturating_sub(offset);
        let length = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
        self.read_data(&state.extents, offset, &mut buffer[..length])?;
        Ok(length)
    }

    /// Reads bytes of a file whose blocks must stay until the return.
    pub(super) fn read_data(
        &self,
        extents: &[Extent],
        mut offset: u64,
        mut output: &mut [u8],
    ) -> Result<()> {
        let block_size = u64::from(self.block_size);
        let mut index = extents.partition_point(|extent| extent.end() * block_size <= offset);
        while !output.is_empty() {
            let extent = extents.get(index);
            let end = extent.map_or(u64::MAX, |extent| extent.end() * block_size);
            let length = usize::try_from(end - offset)
                .map_or(output.len(), |length| length.min(output.len()));
            let (now, later) = output.split_at_mut(length);
            match extent.filter(|extent| extent.place != 0) {
                Some(extent) => {
                    let within = offset - extent.index * block_size;
                    let place = extent.place * block_size + within;
                    self.source.read_exact_at(place, now)?;
                }
                None => now.fill(0),
            }
            offset += length as u64;
            output = later;
            index += 1;
        }
        Ok(())
    }

    /// Writes `data` to an open file at `offset`, and returns the number of bytes. It is
    /// smaller than `data` only if the container is full after them.
    ///
    /// A write beyond the end makes a hole in between, which reads as zeros. A failed
    /// write does not change the file. `time` becomes the time of the change, in
    /// nanoseconds since 1970.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NoSpace`] or [`ApfsError::FileTooLarge`] if the file cannot
    /// have the data, [`ApfsError::Unsupported`] for a file that macOS compressed, and
    /// an error if the handle is not an open file of this volume or if the source fails.
    pub fn write(&self, handle: &ApfsHandle, offset: u64, data: &[u8], time: u64) -> Result<usize> {
        let node = self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        check_size(offset, data.len())?;
        let _writes = node.writes.lock();
        self.store(node, offset, data, time)
    }

    /// Cuts an open file to `size` bytes, or extends it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size(&self, handle: &ApfsHandle, size: u64, time: u64) -> Result<()> {
        let node = self.file_node(handle)?;
        check_size(size, 0)?;
        let _writes = node.writes.lock();
        if size > node.state()?.size {
            self.store(node, size, &[], time)?;
            return Ok(());
        }
        let _content = node.content.lock();
        let keep = size.div_ceil(self.block_size.into());
        let extents = self.change_with(time, Room::Reserve, |change| {
            let state = node.state()?;
            let edit = Edit {
                size,
                extents: replaced(&state.extents, (keep, u64::MAX), &[])?,
                range: (keep, u64::MAX),
                written: 0,
                time,
            };
            change.store_content(&state, &edit, &[])?;
            Ok(Shared::try_new(edit.extents)?)
        })?;
        node.set_content(size, extents);
        Ok(())
    }

    /// Makes a hole from the end of the file to `offset`, and writes `data` after it. The
    /// caller has the writes of the file alone.
    fn store(&self, node: &Node, offset: u64, data: &[u8], time: u64) -> Result<usize> {
        let written = self.store_data(node, offset, data)?;
        self.store_edit(node, &written, time)?;
        let Written {
            write,
            mut reserved,
            ..
        } = written;
        self.metadata.lock().reserved_runs -= reserved.runs.len();
        reserved.runs.clear();
        Ok(write.data.len())
    }

    /// Writes the data to blocks that are not in the file yet.
    // Not inline: the change of the metadata needs the stack too.
    #[inline(never)]
    fn store_data<'w>(&'w self, node: &Node, offset: u64, data: &'w [u8]) -> Result<Written<'w>> {
        let block_size = u64::from(self.block_size);
        let state = node.state()?;
        let size = state.size;
        let first = offset / block_size;
        let tail = Some(size / block_size)
            .filter(|&tail| {
                size % block_size != 0 && offset > size && (tail < first || data.is_empty())
            })
            .filter(|&tail| has_block(&state.extents, tail));
        let mut write = Write {
            size,
            offset,
            data,
            tail,
            first,
        };
        let others = u64::from(tail.is_some());
        let count = if data.is_empty() {
            others
        } else {
            write.end().div_ceil(block_size) - first + others
        };
        let least = if data.is_empty() { count } else { others + 1 };
        let reserved = self.reserve(count, least)?;
        if reserved.count() < count {
            let space = (first + reserved.count() - others) * block_size;
            let length = usize::try_from(space - offset).map_err(|_| ApfsError::NoSpace)?;
            write.data = &data[..length];
        }
        let extents = self.write_data(&state.extents, &write, &reserved.runs)?;
        Ok(Written {
            write,
            reserved,
            extents,
        })
    }

    /// Makes the new blocks a part of the file.
    fn store_edit(&self, node: &Node, written: &Written<'_>, time: u64) -> Result<()> {
        let Written {
            write,
            reserved,
            extents: new,
        } = written;
        let block_size = u64::from(self.block_size);
        let first = write.first;
        let size = write.size.max(write.end());
        let _content = node.content.lock();
        let extents = self.change(time, |change| {
            // Another request can have removed the file in between.
            let state = node.state()?;
            let end = write.end().div_ceil(block_size).max(first);
            let mut extents = try_to_vec(&state.extents)?;
            for &extent in new {
                extents = replaced(&extents, (extent.index, extent.end()), &[extent])?;
            }
            let stored = extents.last().map_or(0, |extent| extent.end());
            extents = with_holes(&extents, size.div_ceil(block_size).max(stored))?;
            let edit = Edit {
                size,
                extents,
                range: (first, if write.data.is_empty() { first } else { end }),
                written: write.data.len() as u64,
                time,
            };
            change.adopt(&reserved.runs)?;
            if let Some(tail) = write.tail {
                change.leave_old(&state, (tail, tail + 1))?;
            }
            change.store_content(&state, &edit, &reserved.runs)?;
            Ok(Shared::try_new(edit.extents)?)
        })?;
        node.set_content(size, extents);
        Ok(())
    }

    /// Takes `count` blocks, or at least `least` if the container is full.
    fn reserve(&self, count: u64, least: u64) -> Result<Reserved<'_>> {
        let mut reserved = Reserved {
            metadata: &self.metadata,
            runs: Vec::new(),
        };
        if count == 0 {
            return Ok(reserved);
        }
        let mut take = |is_last: bool| {
            let mut metadata = self.metadata.lock();
            metadata.free_removed();
            // The change of the metadata needs some blocks too.
            let keep = metadata.keep() * 2;
            let free = metadata.space.free().saturating_sub(keep);
            if free < count && (!is_last || free < least) {
                return Err(ApfsError::NoSpace);
            }
            metadata.take_runs(&self.source, count.min(free), &mut reserved.runs)
        };
        if let Err(error) = take(false) {
            if !matches!(error, ApfsError::NoSpace) {
                return Err(error);
            }
            self.free_queued()?;
            take(true)?;
        }
        Ok(reserved)
    }

    /// Writes the new content to the blocks of `runs`, and returns their places in the
    /// file.
    fn write_data(&self, old: &[Extent], write: &Write<'_>, runs: &[Run]) -> Result<Vec<Extent>> {
        let block_size = u64::from(self.block_size);
        let mut extents: Vec<Extent> = Vec::new();
        let mut buffer = Vec::new();
        let mut count = 0;
        for run in runs {
            let mut block = run.start;
            while block < run.end() {
                let index = write.index(count);
                let start = index * block_size;
                let blocks = if start >= write.offset && start + block_size <= write.end() {
                    let blocks = ((write.end() - start) / block_size).min(run.end() - block);
                    let from = position(start - write.offset)?;
                    let length = position(blocks * block_size)?;
                    let data = &write.data[from..from + length];
                    self.source.write_all_at(block * block_size, data)?;
                    blocks
                } else {
                    buffer.clear();
                    if buffer.capacity() == 0 {
                        buffer = try_zeroed(position(block_size)?)?;
                    }
                    buffer.resize(position(block_size)?, 0);
                    self.mix(old, write, start, &mut buffer)?;
                    self.source.write_all_at(block * block_size, &buffer)?;
                    1
                };
                let extent = Extent {
                    index,
                    length: blocks,
                    place: block,
                };
                match extents.last_mut() {
                    Some(last) if last.end() == index && last.place + last.length == block => {
                        last.length += blocks;
                    }
                    _ => try_push(&mut extents, extent)?,
                }
                block += blocks;
                count += blocks;
            }
        }
        Ok(extents)
    }

    /// Fills a block of zeros, which starts at `start` of the file, with the old and the
    /// new bytes.
    fn mix(&self, old: &[Extent], write: &Write<'_>, start: u64, block: &mut [u8]) -> Result<()> {
        let after = start + block.len() as u64;
        if start < write.size {
            let length = position(write.size.min(after) - start)?;
            self.read_data(old, start, &mut block[..length])?;
        }
        let (from, to) = (write.offset.max(start), write.end().min(after));
        if from < to {
            let data = &write.data[position(from - write.offset)?..position(to - write.offset)?];
            block[position(from - start)?..position(to - start)?].copy_from_slice(data);
        }
        Ok(())
    }
}

/// An offset in the data of a request.
fn position(offset: u64) -> Result<usize> {
    usize::try_from(offset).map_err(|_| ApfsError::FileTooLarge)
}

fn check_size(offset: u64, length: usize) -> Result<()> {
    // The length of an extent has 56 bits, and the largest offset of a system has 63.
    const MAXIMUM: u64 = 1 << 55;
    match offset.checked_add(length as u64) {
        Some(end) if end <= MAXIMUM => Ok(()),
        _ => Err(ApfsError::FileTooLarge),
    }
}

/// Whether a block of a file is not in a hole.
fn has_block(extents: &[Extent], index: u64) -> bool {
    let found = extents.partition_point(|extent| extent.end() <= index);
    extents.get(found).is_some_and(|extent| extent.place != 0)
}

/// Fills the gaps between the extents with holes, up to `end`.
fn with_holes(extents: &[Extent], end: u64) -> Result<Vec<Extent>> {
    let mut list = Vec::new();
    list.try_reserve_exact(extents.len() * 2 + 1)?;
    let mut index = 0;
    let nothing = Extent {
        index: end,
        length: 0,
        place: 0,
    };
    for &extent in extents.iter().chain([&nothing]) {
        if extent.index > index {
            list.push(Extent {
                index,
                length: extent.index - index,
                place: 0,
            });
        }
        if extent.length > 0 {
            list.push(extent);
        }
        index = extent.end();
    }
    // Two holes can follow each other now.
    replaced(&list, (u64::MAX, u64::MAX), &[])
}

/// The content of a file after a change.
struct Edit {
    size: u64,
    extents: Vec<Extent>,
    /// The blocks that the file had here go.
    range: (u64, u64),
    written: u64,
    time: u64,
}

impl<S: ReadAt> Change<'_, S> {
    /// Takes the old blocks in `range` away from a file, which can be removed.
    fn leave_old(&mut self, state: &State, range: (u64, u64)) -> Result<()> {
        if state.life == Life::Removed {
            for extent in state.extents.iter() {
                let part = extent.part(range.0, range.1);
                if let Some(run) = part.and_then(Extent::run) {
                    try_push(&mut self.let_go, run)?;
                }
            }
            return Ok(());
        }
        self.leave_blocks(&state.extents, range, false)
    }

    /// Stores the new content of a file. `runs` are its new blocks.
    fn store_content(&mut self, state: &State, edit: &Edit, runs: &[Run]) -> Result<()> {
        if state.life == Life::Removed {
            // No checkpoint has the file. So its new blocks are free there, and only the
            // handle keeps them.
            self.leave_old(state, edit.range)?;
            for &run in runs {
                self.free_data(run, true)?;
            }
            return Ok(());
        }
        let block_size = u64::from(self.metadata.block_size);
        let mut inode = self.inode(state.number)?;
        if inode.is_compressed() {
            return Err(ApfsError::Unsupported(
                "a change of a file that macOS compressed",
            ));
        }
        Self::check_statistics(&inode)?;
        let stream = if inode.size()?.is_none() {
            let stream = inode.stream_id();
            self.set_stream_count(stream, 1)?;
            stream
        } else {
            self.own_stream(&mut inode, state)?
        };
        self.leave_old(state, edit.range)?;
        self.change_stream(stream, &state.extents, &edit.extents, runs)?;
        let blocks = |is_hole: bool| -> u64 {
            let extents = edit.extents.iter();
            extents
                .filter(|extent| !is_hole || extent.place == 0)
                .map(|extent| extent.length)
                .sum()
        };
        let stream = Stream {
            size: edit.size,
            allocated: blocks(false) * block_size,
            holes: blocks(true) * block_size,
        };
        inode.set_stream(stream, edit.written)?;
        inode.set_u64(super::record::MODIFIED, edit.time);
        inode.set_u64(super::record::CHANGED, edit.time);
        inode.count_change();
        self.put_inode(state.number, &inode)
    }

    /// Returns the stream of a file that no other file shares. The copy of a file has the
    /// same stream until the first change of one of them.
    fn own_stream(&mut self, inode: &mut InodeRecord, state: &State) -> Result<u64> {
        let old = inode.stream_id();
        let count = self.stream_count(old)?;
        if count <= 1 {
            return Ok(old);
        }
        if inode.flags().contains(InodeFlags::SNAPSHOT_COW_EXEMPTION) {
            return Err(corrupt("a file without copies has a shared stream"));
        }
        let stream = self.numbers.next_object;
        self.numbers.next_object += 1;
        self.set_stream_count(old, count - 1)?;
        self.set_stream_count(stream, 1)?;
        self.change_stream(stream, &[], &state.extents, &[])?;
        self.share_blocks(&state.extents)?;
        inode.set_stream_id(stream);
        Ok(stream)
    }
}

impl Metadata {
    fn take_runs<S: ReadAt>(&mut self, source: &S, count: u64, runs: &mut Vec<Run>) -> Result<()> {
        let mut left = count;
        while left > 0 {
            runs.try_reserve(1)?;
            // Each part that a request gives back can split a run of the set.
            let room = (self.reserved_runs + 1).saturating_sub(self.reserved.runs().len());
            self.reserved.reserve(room + 1)?;
            let run = self.space.take(source, left)?.ok_or(ApfsError::NoSpace)?;
            self.reserved.put(run);
            self.reserved_runs += 1;
            runs.push(run);
            left -= run.length;
        }
        Ok(())
    }

    /// Frees the blocks of the removed files without a handle.
    pub(super) fn free_removed(&mut self) {
        loop {
            let found = Cell::new(None);
            self.files.for_each(|node, is_open| {
                if !is_open && node.is(Life::Removed) {
                    let mut state = node.state.write();
                    let previous = found.take();
                    if previous.is_none() {
                        state.life = Life::Closed;
                        found.set(Some(state.extents.clone()));
                    } else {
                        found.set(previous);
                    }
                }
            });
            let Some(extents) = found.take() else {
                return;
            };
            // Without memory, the blocks stay out of use until the next open. The
            // checkpoints have them as free.
            if self.held.reserve(extents.len()).is_ok() {
                for run in extents.iter().filter_map(|extent| extent.run()) {
                    self.held.cut(run);
                }
            }
        }
    }

    /// Tells whether an object has a handle.
    pub(super) fn is_open(&self, number: u64) -> bool {
        let found = Cell::new(false);
        self.files.for_each(|node, is_open| {
            if is_open && node.is_present(number) {
                found.set(true);
            }
        });
        found.get()
    }

    /// Tells the handles of an object that it is removed.
    pub(super) fn note_removed(&self, number: u64) {
        self.files.for_each(|node, _| {
            if node.is_present(number) {
                node.state.write().life = Life::Removed;
            }
        });
    }

    /// Gives a handle its new file.
    pub(super) fn note_created(&self, handle: &ApfsHandle, number: u64) {
        if let Some(node) = self.files.get(&handle.0) {
            let mut state = node.state.write();
            state.life = Life::Present;
            state.number = number;
        }
    }
}
