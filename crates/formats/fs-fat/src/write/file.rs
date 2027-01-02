//! Open files and their data.

use core::sync::atomic::Ordering;

use fsmnt_parser_core::io::{ChainCursor, ChainStart, Rank, Staged, visit_chain};
use fsmnt_parser_core::memory::{Shared, Spare};
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::RwLock;

use super::chain::Chain;
use super::directory::Located;
use super::slots::Directory;
use super::table::{Growth, NewClusters};
use super::{FatWriter, Metadata, write_at, write_zeros};
use crate::dir_entry::{FatAttributes, FatDirEntries};
use crate::error::{FatError, Result};
use crate::io::{Read, Seek, Write};
use crate::time::FatTime;
use crate::value::Content;

/// An open file or directory of a [`FatWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The
/// clusters of a removed file become free when its last handle is gone.
#[derive(Clone, Debug)]
pub struct FatHandle(OpenFile<Node>);

/// Where the entry of an open object is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EntryPlace {
    /// The root directory has no entry.
    Root,
    /// The offset in the volume of the short entry. It identifies the object,
    /// because an empty file has no cluster.
    At(u64),
    Removed,
    /// The file is removed, and its clusters are free.
    Closed,
    /// The file does not exist yet.
    New,
}

/// What an operation must know about a file.
#[derive(Clone, Copy, Debug)]
struct State {
    place: EntryPlace,
    size: u32,
    chain: Chain,
    /// See [`ChainStart::version`].
    version: u64,
    /// The time of the last change in the entry, if a write stored it.
    stamp: Option<(u16, u16)>,
}

/// An open file or directory, which all its handles share.
///
/// A request copies the state. Only a request that has the lock of the metadata
/// alone stores a new one, at the end of its change. So a request always sees a size
/// whose bytes are written, and nobody holds the lock of the state during I/O.
pub(super) struct Node {
    /// Identifies the file for its reserved clusters.
    id: usize,
    is_directory: bool,
    /// A request for data shares it. To cut the file, a request has it alone, so
    /// that no other one uses clusters that are free again.
    data: Lock<()>,
    /// A request that makes the file longer has it until the new bytes are written.
    growth: Lock<()>,
    state: RwLock<State>,
    /// Where the last requests were in the chain.
    cursors: Spare<ChainCursor>,
}

impl Node {
    fn new(
        (locks, id): (Locks, usize),
        place: EntryPlace,
        is_directory: bool,
        size: u32,
        first: Option<u32>,
    ) -> Result<Self> {
        Ok(Self {
            id,
            is_directory,
            data: Lock::new(locks, LockRank::File, ())?,
            growth: Lock::new(locks, LockRank::FileGrowth, ())?,
            state: RwLock::new(State {
                place,
                size,
                chain: Chain::new(first),
                version: 0,
                stamp: None,
            }),
            cursors: Spare::new(),
        })
    }

    /// Returns the state of an object that exists.
    fn state(&self) -> Result<State> {
        let state = *self.state.read();
        match state.place {
            EntryPlace::Closed | EntryPlace::New => Err(FatError::UnknownHandle),
            _ => Ok(state),
        }
    }

    fn place(&self) -> EntryPlace {
        self.state.read().place
    }

    pub(super) const fn id(&self) -> usize {
        self.id
    }

    pub(super) fn is_removed(&self) -> bool {
        self.place() == EntryPlace::Removed
    }

    /// Whether a new file can get this state.
    pub(super) fn is_new(&self) -> bool {
        self.place() == EntryPlace::New
    }

    /// The clusters that a removed file still has.
    pub(super) fn removed_clusters(&self) -> u32 {
        let state = *self.state.read();
        match state.place {
            EntryPlace::Removed => state.chain.known_len().unwrap_or(0),
            _ => 0,
        }
    }

    /// Makes the handles invalid, and returns the clusters to free.
    pub(super) fn close(&self) -> Chain {
        let mut state = self.state.write();
        state.place = EntryPlace::Closed;
        state.chain
    }

    fn is_at(&self, offset: u64) -> bool {
        self.place() == EntryPlace::At(offset)
    }

    pub(super) fn set_place(&self, place: EntryPlace) {
        self.state.write().place = place;
    }
}

/// The clusters for a request that makes a file longer.
struct Layout {
    /// The chain of the file, and its bytes.
    chain: Option<ChainStart>,
    chain_bytes: u64,
    /// The clusters that follow when the request is done.
    new: Option<NewClusters>,
}

impl FatWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<FatHandle> {
        self.open_with(fs, path, |_| ()).map(|(handle, ())| handle)
    }

    /// Opens a file or directory, and calls `read` before the object can change.
    /// `read` works as in [`without_changes`](Self::without_changes).
    ///
    /// # Errors
    ///
    /// See [`open`](Self::open).
    pub fn open_with<T: Read + Seek, R>(
        &self,
        fs: &mut T,
        path: &str,
        read: impl FnOnce(&mut Staged<'_, T>) -> R,
    ) -> Result<(FatHandle, R)> {
        let fs = &mut self.stage.on(fs);
        let metadata = self.metadata.share();
        let handle = metadata.open(fs, path)?;
        Ok((handle, read(fs)))
    }

    /// Makes a handle for a file that [`create_at`](Self::create_at) creates.
    /// Until then, it gives access to nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn new_handle(&self) -> Result<FatHandle> {
        let metadata = self.metadata.share();
        let node = Node::new(metadata.new_node(), EntryPlace::New, false, 0, None)?;
        let file = metadata
            .files
            .open(Shared::try_new(node)?, |_| false, Node::is_removed)?;
        Ok(FatHandle(file))
    }

    pub(super) fn node<'h>(&self, handle: &'h FatHandle) -> Result<&'h Node> {
        self.owner.get(&handle.0).ok_or(FatError::UnknownHandle)
    }

    fn file_node<'h>(&self, handle: &'h FatHandle) -> Result<&'h Node> {
        let node = self.node(handle)?;
        node.state()?;
        if node.is_directory {
            return Err(FatError::IsADirectory);
        }
        Ok(node)
    }

    /// Returns the size of an open file. A directory has the size 0.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &FatHandle) -> Result<u32> {
        Ok(self.node(handle)?.state()?.size)
    }

    /// Returns the first cluster of an open file or directory, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn first_cluster(&self, handle: &FatHandle) -> Result<Option<u32>> {
        Ok(self.node(handle)?.state()?.chain.first())
    }

    /// Calls `read` with the entries of an open directory, which does not change
    /// until `read` returns. `read` must not use this writer, because a thread
    /// cannot lock two times.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open directory of this volume.
    pub fn list<T: Read + Seek, R>(
        &self,
        fs: &mut T,
        handle: &FatHandle,
        read: impl FnOnce(FatDirEntries<'_>, &mut Staged<'_, T>) -> R,
    ) -> Result<R> {
        let node = self.node(handle)?;
        let _metadata = self.metadata.share();
        let state = node.state()?;
        if !node.is_directory {
            return Err(FatError::NotADirectory);
        }
        let entries = match (state.chain.first(), state.place) {
            (Some(first), _) => FatDirEntries::new_cluster_chain(&self.fat, first),
            (None, EntryPlace::Root) => self.fat.root_dir_entries(),
            (None, _) => return Err(FatError::InvalidCluster { cluster: 0 }),
        };
        Ok(read(entries, &mut self.stage.on(fs)))
    }

    /// Reads from an open file, and returns the number of bytes. It is smaller
    /// than the buffer only at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open file of this volume, or if
    /// the data cannot be read.
    pub fn read<T: Read + Seek>(
        &self,
        fs: &mut T,
        handle: &FatHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let node = self.file_node(handle)?;
        let _data = node.data.share();
        let state = node.state()?;
        let content = Content {
            geometry: self.fat.file_geometry(),
            first_cluster: state.chain.first(),
            version: state.version,
            size: u64::from(state.size),
        };
        content.read_at(&mut self.stage.on(fs), &node.cursors, offset, buffer)
    }

    /// Writes `data` to an open file at `offset`, and returns the number of
    /// bytes. It is smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end fills the space in between with zeros. A failed
    /// write does not change the size. `time` becomes the time of the change.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::DiskFull`] or [`FatError::FileTooLarge`] if the file
    /// cannot grow, and an error if the handle is not an open file of this
    /// volume or if a write fails.
    pub fn write<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &FatHandle,
        offset: u64,
        data: &[u8],
        time: FatTime,
    ) -> Result<usize> {
        let node = self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|length| offset.checked_add(length))
            .and_then(|end| u32::try_from(end).ok())
            .ok_or(FatError::FileTooLarge)?;
        let _data = node.data.share();
        self.mark(fs)?;
        let fs = &mut self.stage.on(fs);
        if u64::from(end) > self.stored_end(fs, node)? {
            let _growth = node.growth.lock();
            // Another request can have made the file longer in between.
            if u64::from(end) > self.stored_end(fs, node)? {
                return self.write_longer(fs, node, offset, data, time);
            }
        }
        let layout = self.layout(&node.state()?);
        let written = self.store(fs, node, &layout, offset, data);
        self.note_damage(written)?;
        self.stamp(fs, node, time)?;
        Ok(data.len())
    }

    /// Writes data whose end is after the end of the file.
    fn write_longer<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        offset: u64,
        data: &[u8],
        time: FatTime,
    ) -> Result<usize> {
        let length = u64::try_from(data.len()).map_err(|_| FatError::FileTooLarge)?;
        let end = u32::try_from(offset + length).map_err(|_| FatError::FileTooLarge)?;
        let (end, new) = self.reserve(fs, node, end, |end| u64::from(end) > offset)?;
        let count = usize::try_from(u64::from(end) - offset).map_err(|_| FatError::DiskFull)?;
        let size = node.state()?.size.max(end);
        self.extend(fs, node, new, (size, time), |fs, layout, stored| {
            self.clear(fs, node, layout, stored, offset)?;
            self.store(fs, node, layout, offset, &data[..count])
        })?;
        Ok(count)
    }

    /// Cuts an open file to `size` bytes, or extends it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &FatHandle,
        size: u64,
        time: FatTime,
    ) -> Result<()> {
        let node = self.file_node(handle)?;
        let size = u32::try_from(size).map_err(|_| FatError::FileTooLarge)?;
        self.mark(fs)?;
        let fs = &mut self.stage.on(fs);
        loop {
            if self.set_longer(fs, node, size, time)? {
                return Ok(());
            }
            let _data = node.data.lock();
            // Another request can have cut the file in between.
            if u64::from(size) <= self.stored_end(fs, node)? {
                let mut metadata = self.metadata.lock();
                return metadata.change(fs, |metadata, fs| metadata.cut(fs, node, size, time));
            }
        }
    }

    /// Extends a file with zeros. Returns `false` if it has `size` bytes already.
    fn set_longer<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        size: u32,
        time: FatTime,
    ) -> Result<bool> {
        let _data = node.data.share();
        let _growth = node.growth.lock();
        if u64::from(size) <= self.stored_end(fs, node)? {
            return Ok(false);
        }
        let (_, new) = self.reserve(fs, node, size, |end| end == size)?;
        self.extend(fs, node, new, (size, time), |fs, layout, stored| {
            self.clear(fs, node, layout, stored, u64::from(size))
        })?;
        Ok(true)
    }

    /// The end of the data: the size, unless the chain is too short for it.
    fn stored_end<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
    ) -> Result<u64> {
        let state = node.state()?;
        let clusters = match state.chain.known_len() {
            Some(clusters) => clusters,
            None => self.metadata.lock().measure(fs, node)?,
        };
        let space = u64::from(clusters) * u64::from(self.fat.cluster_size());
        Ok(space.min(u64::from(state.size)))
    }

    /// Takes the clusters for a file with `end` bytes. If the volume has too few,
    /// the end moves to the last byte that fits, and `is_enough` tells whether that
    /// helps.
    fn reserve<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        end: u32,
        is_enough: impl FnOnce(u32) -> bool,
    ) -> Result<(u32, Option<NewClusters>)> {
        let old_count = node.state()?.chain.known_len().unwrap_or(0);
        let cluster_size = self.fat.cluster_size();
        let Some(missing) = end
            .div_ceil(cluster_size)
            .checked_sub(old_count)
            .filter(|&missing| missing > 0)
        else {
            return Ok((end, None));
        };
        self.metadata.lock().change(fs, |metadata, fs| {
            let count = missing.min(metadata.table.free_count());
            let space = u64::from(old_count + count) * u64::from(cluster_size);
            let end = u32::try_from(space).map_or(end, |space| space.min(end));
            if !is_enough(end) {
                return Err(FatError::DiskFull);
            }
            let growth = Growth {
                owner: node.id,
                old: node.state()?.chain.known_end(),
            };
            let new = match count {
                0 => None,
                count => Some(metadata.table.allocate(fs, count, Some(growth))?),
            };
            Ok((end, new))
        })
    }

    /// Stores the bytes of a longer file, and then its size. `store` gets the old end
    /// of the data. If it fails, the new clusters are free again.
    fn extend<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        new: Option<NewClusters>,
        (size, time): (u32, FatTime),
        store: impl FnOnce(&mut Staged<'_, T>, &Layout, u64) -> Result<()>,
    ) -> Result<()> {
        let stored = self.stored_end(fs, node)?;
        let layout = Layout {
            new,
            ..self.layout(&node.state()?)
        };
        let result = store(fs, &layout, stored);
        let mut metadata = self.metadata.lock();
        if result.is_err() {
            metadata.note_damage(&result);
            if let Some(new) = new {
                // Report the first error.
                let _ =
                    metadata.change(fs, |metadata, fs| metadata.table.free_chain(fs, new.first));
            }
            return result;
        }
        metadata.change(fs, |metadata, fs| metadata.add(fs, node, new, size, time))
    }

    fn layout(&self, state: &State) -> Layout {
        let clusters = state.chain.known_len().unwrap_or(0);
        Layout {
            chain: state.chain.first().map(|first| ChainStart {
                first,
                version: state.version,
            }),
            chain_bytes: u64::from(clusters) * u64::from(self.fat.cluster_size()),
            new: None,
        }
    }

    /// Calls `access` for each piece of `length` bytes at `offset` of a file that is
    /// together in the volume, with the offset in the volume and the length.
    fn visit<T: Read + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        layout: &Layout,
        (offset, length): (u64, u64),
        mut access: impl FnMut(&mut T, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let geometry = self.fat.file_geometry();
        let in_chain = layout.chain_bytes.saturating_sub(offset).min(length);
        if let Some(chain) = layout.chain.filter(|_| in_chain > 0) {
            let range = (offset, in_chain);
            let done = visit_chain(&geometry, fs, chain, &node.cursors, range, &mut access)?;
            if done < in_chain {
                let cluster = chain.first;
                return Err(FatError::InvalidCluster { cluster });
            }
        }
        if in_chain == length {
            return Ok(());
        }
        let Some(new) = layout.new else {
            return Err(FatError::InvalidCluster { cluster: 0 });
        };
        let first = new.first;
        let range = (offset + in_chain - layout.chain_bytes, length - in_chain);
        if new.is_contiguous {
            return access(fs, self.fat.cluster_offset(first)? + range.0, range.1);
        }
        let chain = ChainStart { first, version: 0 };
        let done = visit_chain(&geometry, fs, chain, &Spare::new(), range, access)?;
        if done < range.1 {
            return Err(FatError::InvalidCluster { cluster: first });
        }
        Ok(())
    }

    /// Writes `data` at `offset` of a file, which has the clusters for it.
    fn store<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        layout: &Layout,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let length = u64::try_from(data.len()).map_err(|_| FatError::FileTooLarge)?;
        let mut rest = data;
        self.visit(fs, node, layout, (offset, length), |fs, place, piece| {
            let piece = usize::try_from(piece).map_err(|_| FatError::FileTooLarge)?;
            let (now, later) = rest.split_at(piece);
            rest = later;
            write_at(fs, place, now)
        })
    }

    /// Writes zeros from `start` to `end` of a file, which has the clusters for it.
    fn clear<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        layout: &Layout,
        start: u64,
        end: u64,
    ) -> Result<()> {
        let range = (start, end.saturating_sub(start));
        self.visit(fs, node, layout, range, write_zeros)
    }

    fn note_damage<R>(&self, result: Result<R>) -> Result<R> {
        if matches!(result, Err(FatError::Io(_))) {
            self.metadata.lock().note_damage(&result);
        }
        result
    }

    /// Stores the time of a change that keeps the size. Most writes have the time of
    /// the one before, in the steps of two seconds that FAT knows.
    fn stamp<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        time: FatTime,
    ) -> Result<()> {
        if node.state()?.stamp == Some(stamp_of(time)) {
            return Ok(());
        }
        self.metadata
            .lock()
            .change(fs, |_, fs| Metadata::stamp(fs, node, time))
    }
}

/// The part of a time that the entry stores for the last change.
fn stamp_of(time: FatTime) -> (u16, u16) {
    (time.raw_date(), time.raw_time())
}

impl Metadata {
    /// The locks and the identifier for a new node.
    fn new_node(&self) -> (Locks, usize) {
        (self.locks, self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<FatHandle> {
        let components = super::tree::components(path)?;
        let (place, is_directory, size, first) =
            if let Some((name, parent)) = components.split_last() {
                let parent = self.directory(fs, parent, None)?;
                let entry = self.lookup(fs, parent, name)?.ok_or(FatError::NotFound)?;
                (
                    EntryPlace::At(entry.offset),
                    entry.data.is_directory(),
                    entry.data.file_size(),
                    self.first_cluster(&entry.data)?,
                )
            } else {
                let first = match self.root() {
                    Directory::FixedRoot => None,
                    Directory::Chain(first) => Some(first),
                };
                (EntryPlace::Root, true, 0, first)
            };
        let node = Node::new(self.new_node(), place, is_directory, size, first)?;
        // The other handles of the object have its state already. A removed file
        // keeps its state until its clusters are free.
        let is_same = |node: &Node| node.place() == place;
        let file = self
            .files
            .open(Shared::try_new(node)?, is_same, Node::is_removed)?;
        Ok(FatHandle(file))
    }

    /// Tells the handles of the object at `from` that its entry is at `to` now.
    pub(super) fn move_node(&self, from: u64, to: u64) {
        self.files.for_each(|node, _| {
            if node.is_at(from) {
                node.set_place(EntryPlace::At(to));
            }
        });
    }

    /// Tells the handles of the object at `offset` that its entry can have another
    /// time or other attributes, so the next write must store them.
    pub(super) fn forget_stamp(&self, offset: u64) {
        self.files.for_each(|node, _| {
            if node.is_at(offset) {
                node.state.write().stamp = None;
            }
        });
    }

    /// Checks the clusters of an object that is about to go.
    ///
    /// A damaged chain can lead to the clusters of another file, so the object
    /// must stay until a checker repairs it.
    pub(super) fn check_clusters<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        let mut chain = Chain::new(self.first_cluster(&entry.data)?);
        chain.len(&mut self.table, fs)?;
        // The open handles can outlive the entry, and `free_clusters` must know
        // what they hold.
        self.files.for_each(|node, _| {
            if node.is_at(entry.offset) {
                node.state.write().chain = chain;
            }
        });
        Ok(())
    }

    /// Frees the clusters of an object without an entry, or leaves them to its
    /// open handles.
    pub(super) fn release<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        let mut in_use = false;
        self.files.retain(|node, is_open| {
            if !node.is_at(entry.offset) {
                return true;
            }
            node.set_place(EntryPlace::Removed);
            in_use = is_open;
            is_open
        });
        match self.first_cluster(&entry.data)? {
            Some(first) if !in_use => self.table.free_chain(fs, first),
            _ => Ok(()),
        }
    }

    /// Counts the clusters of a file, and checks its whole chain.
    fn measure<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
    ) -> Result<u32> {
        let mut chain = node.state()?.chain;
        let count = chain.len(&mut self.table, fs)?;
        node.state.write().chain = chain;
        Ok(count)
    }

    /// Adds clusters with data to a file, and stores its new size.
    fn add<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        new: Option<NewClusters>,
        size: u32,
        time: FatTime,
    ) -> Result<()> {
        let mut state = node.state()?;
        if let Some(new) = new {
            state.chain.append(&mut self.table, fs, new)?;
            state.version += 1;
        }
        let result = Self::store_file(fs, Rank::Head, &mut state, size, time);
        // The chain is longer, also after an error.
        *node.state.write() = state;
        result
    }

    /// Cuts a file to `size` bytes, which it has.
    fn cut<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        size: u32,
        time: FatTime,
    ) -> Result<()> {
        let mut state = node.state()?;
        let keep = size.div_ceil(self.fat.cluster_size());
        let result = Self::store_file(fs, Rank::Erase, &mut state, size, time)
            .and_then(|()| state.chain.cut(&mut self.table, fs, keep));
        // No other request uses the chain now.
        node.cursors.clear();
        *node.state.write() = state;
        result
    }

    fn stamp<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        node: &Node,
        time: FatTime,
    ) -> Result<()> {
        let mut state = node.state()?;
        let size = state.size;
        Self::store_file(fs, Rank::Head, &mut state, size, time)?;
        *node.state.write() = state;
        Ok(())
    }

    /// Stores the size and the first cluster in the entry of an open file.
    fn store_file<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        rank: Rank,
        file: &mut State,
        size: u32,
        time: FatTime,
    ) -> Result<()> {
        if let EntryPlace::At(offset) = file.place {
            let first = file.chain.first().filter(|_| size > 0);
            Self::edit_entry(fs, rank, offset, |entry| {
                entry.file_size = size.into();
                entry.set_first_cluster(first);
                entry.set_modified(time);
                entry.access_date = time.raw_date().into();
                entry.attributes |= FatAttributes::ARCHIVE.bits();
            })?;
        }
        file.size = size;
        file.stamp = Some(stamp_of(time));
        Ok(())
    }
}
