//! Open files and their data.

use core::sync::atomic::Ordering;

use fsmnt_parser_core::io::{ChainCursor, ChainStart, Rank, Staged, read_chain, visit_chain};
use fsmnt_parser_core::memory::{Shared, Spare};
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::RwLock;

use super::directory::Located;
use super::set::DataPlace;
use super::slots::Offsets;
use super::stream::{NewClusters, Stream};
use super::{ExFatWriter, Metadata, read_at, write_at, write_zeros};
use crate::dir_entry::ExFatFileAttributes;
use crate::dir_iter::ExFatDirEntries;
use crate::error::{ExFatError, Result};
use crate::fat::ClusterSpan;
use crate::io::{Read, Seek, Write};
use crate::time::ExFatTimestamp;

/// An open file or directory of an [`ExFatWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The
/// clusters of a removed file become free when its last handle is gone.
#[derive(Clone, Debug)]
pub struct ExFatHandle(OpenFile<Node>);

/// Where the entry set of an open object is.
#[derive(Clone, Copy, Debug)]
pub(super) enum SetPlace {
    /// The root directory has no entry set.
    Root,
    /// The offsets in the volume of the slots. The first one identifies the
    /// object, because an empty file has no cluster.
    At(Offsets),
    Removed,
    /// The file is removed, and its clusters are free.
    Closed,
    /// The file does not exist yet.
    New,
}

impl SetPlace {
    fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Root, Self::Root) => true,
            (Self::At(slots), Self::At(other)) => slots[0] == other[0],
            _ => false,
        }
    }
}

/// What an operation must know about a file.
#[derive(Clone, Copy, Debug)]
struct State {
    place: SetPlace,
    size: u64,
    /// The bytes that were written. The rest of the file reads as zeros.
    valid: u64,
    stream: Stream,
    /// See [`ChainStart::version`].
    version: u64,
    /// The time of the last change in the entry set, if a write stored it.
    stamp: Option<ExFatTimestamp>,
}

impl State {
    fn chain(&self, first: u32) -> ChainStart {
        ChainStart {
            first,
            version: self.version,
        }
    }
}

/// An open file or directory, which all its handles share.
///
/// A request copies the state. Only a request that has the lock of the metadata
/// alone stores a new one, at the end of its change. So a request always sees valid
/// bytes that are written, and nobody holds the lock of the state during I/O.
pub(super) struct Node {
    /// Identifies the file for its reserved clusters.
    id: usize,
    is_directory: bool,
    /// A request for data shares it. To cut the file, a request has it alone, so
    /// that no other one uses clusters that are free again.
    data: Lock<()>,
    /// A request that writes after the valid bytes has it until the new bytes are
    /// written.
    growth: Lock<()>,
    state: RwLock<State>,
    /// Where the last requests were in the chain.
    cursors: Spare<ChainCursor>,
}

impl Node {
    fn new(
        (locks, id): (Locks, usize),
        place: SetPlace,
        is_directory: bool,
        (size, valid): (u64, u64),
        stream: Stream,
    ) -> Result<Self> {
        Ok(Self {
            id,
            is_directory,
            data: Lock::new(locks, LockRank::File, ())?,
            growth: Lock::new(locks, LockRank::FileGrowth, ())?,
            state: RwLock::new(State {
                place,
                size,
                valid,
                stream,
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
            SetPlace::Closed | SetPlace::New => Err(ExFatError::UnknownHandle),
            _ => Ok(state),
        }
    }

    pub(super) const fn id(&self) -> usize {
        self.id
    }

    pub(super) fn is_removed(&self) -> bool {
        matches!(self.state.read().place, SetPlace::Removed)
    }

    /// Whether a new file can get this state.
    pub(super) fn is_new(&self) -> bool {
        matches!(self.state.read().place, SetPlace::New)
    }

    /// The clusters that a removed file still has.
    pub(super) fn removed_clusters(&self) -> u32 {
        let state = self.state.read();
        match state.place {
            SetPlace::Removed => state.stream.count(),
            _ => 0,
        }
    }

    /// Makes the handles invalid, and returns the clusters to free.
    pub(super) fn close(&self) -> Stream {
        let mut state = self.state.write();
        state.place = SetPlace::Closed;
        state.stream
    }

    fn is_at(&self, offset: u64) -> bool {
        matches!(&self.state.read().place, SetPlace::At(slots) if slots[0] == offset)
    }

    pub(super) fn set_place(&self, place: SetPlace) {
        self.state.write().place = place;
    }
}

impl ExFatWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<ExFatHandle> {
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
    ) -> Result<(ExFatHandle, R)> {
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
    pub fn new_handle(&self) -> Result<ExFatHandle> {
        let metadata = self.metadata.share();
        let stream = Stream::empty();
        let node = Node::new(metadata.new_node(), SetPlace::New, false, (0, 0), stream)?;
        let file = metadata
            .files
            .open(Shared::try_new(node)?, |_| false, Node::is_removed)?;
        Ok(ExFatHandle(file))
    }

    pub(super) fn node<'h>(&self, handle: &'h ExFatHandle) -> Result<&'h Node> {
        self.owner.get(&handle.0).ok_or(ExFatError::UnknownHandle)
    }

    fn file_node<'h>(&self, handle: &'h ExFatHandle) -> Result<&'h Node> {
        let node = self.node(handle)?;
        node.state()?;
        if node.is_directory {
            return Err(ExFatError::IsADirectory);
        }
        Ok(node)
    }

    /// Returns the size of an open file. A directory has the size of its
    /// clusters.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &ExFatHandle) -> Result<u64> {
        Ok(self.node(handle)?.state()?.size)
    }

    /// Returns the first cluster of an open file or directory, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn first_cluster(&self, handle: &ExFatHandle) -> Result<Option<u32>> {
        Ok(self.node(handle)?.state()?.stream.first())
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
        handle: &ExFatHandle,
        read: impl FnOnce(ExFatDirEntries<'_>, &mut Staged<'_, T>) -> R,
    ) -> Result<R> {
        let node = self.node(handle)?;
        let metadata = self.metadata.share();
        let state = node.state()?;
        if !node.is_directory {
            return Err(ExFatError::NotADirectory);
        }
        let stream = match state.place {
            SetPlace::Root => metadata.root,
            _ => state.stream,
        };
        let first = stream
            .first()
            .ok_or(ExFatError::InvalidCluster { cluster: 0 })?;
        let clusters = ClusterSpan {
            first,
            count: Some(stream.count()),
            contiguous: stream.is_contiguous(),
        };
        let entries = ExFatDirEntries::new(&self.exfat, clusters);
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
        handle: &ExFatHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let node = self.file_node(handle)?;
        let _data = node.data.share();
        let state = node.state()?;
        let fits = |end: u64| {
            let left = end.saturating_sub(offset);
            usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()))
        };
        let (stored, count) = (fits(state.valid), fits(state.size));
        buffer[stored..count].fill(0);
        if stored == 0 {
            return Ok(count);
        }
        let stream = state.stream;
        let first = stream.first().unwrap_or(0);
        let invalid = ExFatError::InvalidCluster { cluster: first };
        let buffer = &mut buffer[..stored];
        let fs = &mut self.stage.on(fs);
        if stream.is_contiguous() {
            read_at(fs, self.contiguous_offset(&stream)? + offset, buffer)?;
        } else {
            let chain = state.chain(first);
            if read_chain(&*self.exfat, fs, chain, &node.cursors, offset, buffer)? < stored {
                return Err(invalid);
            }
        }
        Ok(count)
    }

    /// The offset in the volume of a contiguous stream, whose clusters the volume
    /// has.
    fn contiguous_offset(&self, stream: &Stream) -> Result<u64> {
        let first = stream.first().unwrap_or(0);
        let last = first
            .checked_add(stream.count().saturating_sub(1))
            .ok_or(ExFatError::InvalidCluster { cluster: first })?;
        self.exfat.cluster_offset(last)?;
        self.exfat.cluster_offset(first)
    }

    /// Writes `data` to an open file at `offset`, and returns the number of
    /// bytes. It is smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end fills the space in between with zeros. A failed
    /// write does not change the size. `time` becomes the time of the change.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::DiskFull`] if the file cannot grow, and an error if
    /// the handle is not an open file of this volume or if a write fails.
    pub fn write<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExFatHandle,
        offset: u64,
        data: &[u8],
        time: ExFatTimestamp,
    ) -> Result<usize> {
        let node = self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|length| offset.checked_add(length))
            .ok_or(ExFatError::FileTooLarge)?;
        let _data = node.data.share();
        self.mark(fs)?;
        let fs = &mut self.stage.on(fs);
        if end > self.checked_state(fs, node)?.valid {
            let _growth = node.growth.lock();
            // Another request can have made the file longer in between.
            let state = self.checked_state(fs, node)?;
            if end > state.valid {
                return self.write_longer(fs, node, &state, (offset, end), data, time);
            }
        }
        let written = self.store(fs, node, &node.state()?, None, offset, data);
        self.note_damage(written)?;
        self.stamp(fs, node, time)?;
        Ok(data.len())
    }

    /// Writes data whose end is after the valid bytes of the file.
    fn write_longer<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        state: &State,
        (offset, end): (u64, u64),
        data: &[u8],
        time: ExFatTimestamp,
    ) -> Result<usize> {
        let old_count = state.stream.count();
        let held = u64::from(old_count) * u64::from(self.exfat.cluster_size());
        let (mut end, mut new) = (end, None);
        if end.max(state.size) > held {
            let mut metadata = self.metadata.lock();
            (end, new) = metadata.change(fs, |metadata, fs| {
                let space = &mut metadata.space;
                let most = old_count.saturating_add(space.bitmap.free_count());
                let end = end.min(space.bytes(most));
                if end <= offset {
                    return Err(ExFatError::DiskFull);
                }
                let needed = space.clusters_for(end.max(state.size))?;
                let mut stream = state.stream;
                let new =
                    stream.reserve(space, fs, needed.saturating_sub(old_count), Some(node.id))?;
                Ok((end, Some(new)))
            })?;
        }
        let count = usize::try_from(end - offset).map_err(|_| ExFatError::DiskFull)?;
        let stored = self
            .clear(fs, node, state, new.as_ref(), state.valid, offset)
            .and_then(|()| self.store(fs, node, state, new.as_ref(), offset, &data[..count]));

        let mut metadata = self.metadata.lock();
        if stored.is_err() {
            metadata.note_damage(&stored);
            if let Some(new) = new {
                // Report the first error.
                let _ = metadata.change(fs, |metadata, fs| {
                    new.release(&mut metadata.space, fs);
                    Ok(())
                });
            }
            return stored.map(|()| 0);
        }
        let sizes = (state.size.max(end), end);
        metadata.change(fs, |metadata, fs| {
            metadata.add(fs, node, new.as_ref(), sizes, time)
        })?;
        Ok(count)
    }

    /// Cuts an open file to `size` bytes, or extends it with zeros.
    ///
    /// The new bytes need no writes, because the volume stores how many bytes
    /// of a file are valid.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExFatHandle,
        size: u64,
        time: ExFatTimestamp,
    ) -> Result<()> {
        let node = self.file_node(handle)?;
        self.mark(fs)?;
        let fs = &mut self.stage.on(fs);
        loop {
            {
                let _data = node.data.share();
                let _growth = node.growth.lock();
                if size >= node.state()?.size {
                    let mut metadata = self.metadata.lock();
                    return metadata
                        .change(fs, |metadata, fs| metadata.set_longer(fs, node, size, time));
                }
            }
            let _data = node.data.lock();
            // Another request can have cut the file in between.
            if size < node.state()?.size {
                let mut metadata = self.metadata.lock();
                return metadata.change(fs, |metadata, fs| metadata.cut(fs, node, size, time));
            }
        }
    }

    /// Returns the state of a file whose clusters are checked. A change of a damaged
    /// file could harm other files.
    fn checked_state<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
    ) -> Result<State> {
        let state = node.state()?;
        if state.stream.is_checked() {
            return Ok(state);
        }
        self.metadata.lock().check(fs, node)
    }

    /// Calls `access` for each piece of `length` bytes at `offset` of a file that is
    /// together in the volume, with the offset in the volume and the length. The
    /// clusters `new` follow the ones of the file.
    fn visit<T: Read + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        state: &State,
        new: Option<&NewClusters>,
        (offset, length): (u64, u64),
        mut access: impl FnMut(&mut T, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let cluster_size = u64::from(self.exfat.cluster_size());
        let held = u64::from(state.stream.count()) * cluster_size;
        let in_stream = held.saturating_sub(offset).min(length);
        if let Some(first) = state.stream.first().filter(|_| in_stream > 0) {
            if state.stream.is_contiguous() {
                let start = self.contiguous_offset(&state.stream)?;
                access(fs, start + offset, in_stream)?;
            } else {
                let (chain, range) = (state.chain(first), (offset, in_stream));
                let exfat = &*self.exfat;
                let done = visit_chain(exfat, fs, chain, &node.cursors, range, &mut access)?;
                if done < in_stream {
                    return Err(ExFatError::InvalidCluster { cluster: first });
                }
            }
        }
        let mut left = length - in_stream;
        if left == 0 {
            return Ok(());
        }
        let mut before = offset + in_stream - held;
        for &(first, count) in new.map_or(&[][..], |new| &new.0) {
            let bytes = u64::from(count) * cluster_size;
            if before >= bytes {
                before -= bytes;
                continue;
            }
            let piece = (bytes - before).min(left);
            access(fs, self.exfat.cluster_offset(first)? + before, piece)?;
            before = 0;
            left -= piece;
            if left == 0 {
                return Ok(());
            }
        }
        Err(ExFatError::InvalidCluster { cluster: 0 })
    }

    /// Writes `data` at `offset` of a file, which has the clusters for it.
    fn store<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        state: &State,
        new: Option<&NewClusters>,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let length = u64::try_from(data.len()).map_err(|_| ExFatError::FileTooLarge)?;
        let mut rest = data;
        self.visit(
            fs,
            node,
            state,
            new,
            (offset, length),
            |fs, place, piece| {
                let piece = usize::try_from(piece).map_err(|_| ExFatError::FileTooLarge)?;
                let (now, later) = rest.split_at(piece);
                rest = later;
                write_at(fs, place, now)
            },
        )
    }

    /// Writes zeros from `start` to `end` of a file, which has the clusters for it.
    fn clear<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        state: &State,
        new: Option<&NewClusters>,
        start: u64,
        end: u64,
    ) -> Result<()> {
        let range = (start, end.saturating_sub(start));
        self.visit(fs, node, state, new, range, write_zeros)
    }

    fn note_damage<R>(&self, result: Result<R>) -> Result<R> {
        if matches!(result, Err(ExFatError::Io(_))) {
            self.metadata.lock().note_damage(&result);
        }
        result
    }

    /// Stores the time of a change that keeps the sizes, unless the entry set has it
    /// already.
    fn stamp<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        time: ExFatTimestamp,
    ) -> Result<()> {
        if node.state()?.stamp == Some(time) {
            return Ok(());
        }
        self.metadata.lock().change(fs, |metadata, fs| {
            let state = node.state()?;
            metadata.add(fs, node, None, (state.size, state.valid), time)
        })
    }
}

impl Metadata {
    /// The locks and the identifier for a new node.
    fn new_node(&self) -> (Locks, usize) {
        (self.locks, self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<ExFatHandle> {
        let components = super::tree::components(path)?;
        let (place, is_directory, sizes, stream) =
            if let Some((name, parent)) = components.split_last() {
                let parent = self.directory(fs, parent, None)?;
                let entry = self
                    .lookup(fs, &parent, name)?
                    .ok_or(ExFatError::NotFound)?;
                let data = entry.set.data();
                (
                    SetPlace::At(entry.slots),
                    entry.set.is_directory(),
                    (data.size, data.valid.min(data.size)),
                    self.stream_of(&entry.set)?,
                )
            } else {
                (SetPlace::Root, true, (0, 0), Stream::empty())
            };
        let node = Node::new(self.new_node(), place, is_directory, sizes, stream)?;
        // The other handles of the object have its state already. A removed file
        // keeps its state until its clusters are free.
        let is_same = |node: &Node| node.state.read().place.is_same(&place);
        let file = self
            .files
            .open(Shared::try_new(node)?, is_same, Node::is_removed)?;
        Ok(ExFatHandle(file))
    }

    /// Tells the handles of the object at `from` where its entry set is now.
    pub(super) fn move_node(&self, from: u64, to: Offsets) {
        self.files.for_each(|node, _| {
            if node.is_at(from) {
                node.set_place(SetPlace::At(to));
            }
        });
    }

    /// Tells the handles of a directory about its new clusters.
    pub(super) fn update_directory_node(&self, offset: u64, stream: Stream) {
        self.files.for_each(|node, _| {
            if node.is_at(offset) {
                node.state.write().stream = stream;
            }
        });
    }

    /// Tells the handles of the object at `offset` that its entry set can have
    /// another time or other attributes, so the next write must store them.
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
        for data in entry.set.vendor_data() {
            self.data_stream(data)?.check(&mut self.space, fs)?;
        }
        self.stream_of(&entry.set)?.check(&mut self.space, fs)
    }

    /// Frees the clusters of an object without an entry set, or leaves them to
    /// its open handles.
    pub(super) fn release<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        for data in entry.set.vendor_data() {
            self.data_stream(data)?.cut(&mut self.space, fs, 0)?;
        }
        let mut in_use = false;
        self.files.retain(|node, is_open| {
            if !node.is_at(entry.slots[0]) {
                return true;
            }
            node.set_place(SetPlace::Removed);
            in_use = is_open;
            is_open
        });
        if in_use {
            return Ok(());
        }
        self.stream_of(&entry.set)?.cut(&mut self.space, fs, 0)
    }

    fn check<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
    ) -> Result<State> {
        let mut state = node.state()?;
        state.stream.check(&mut self.space, fs)?;
        *node.state.write() = state;
        Ok(state)
    }

    /// Adds clusters with data to a file, and stores its new sizes.
    fn add<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        new: Option<&NewClusters>,
        sizes: (u64, u64),
        time: ExFatTimestamp,
    ) -> Result<()> {
        let mut state = node.state()?;
        let old_count = state.stream.count();
        if let Some(new) = new {
            state.stream.append(&mut self.space, fs, new)?;
            state.version += 1;
        }
        let result = Self::store_file(fs, Rank::Head, &mut state, sizes, time);
        if result.is_err() {
            // Report the first error.
            let _ = state.stream.cut(&mut self.space, fs, old_count);
        }
        *node.state.write() = state;
        result
    }

    /// Makes a file longer, without new valid bytes.
    fn set_longer<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        size: u64,
        time: ExFatTimestamp,
    ) -> Result<()> {
        let mut state = self.check(fs, node)?;
        let needed = self.space.clusters_for(size)?;
        let missing = needed.saturating_sub(state.stream.count());
        let new = match missing {
            0 => None,
            missing => Some(state.stream.reserve(&mut self.space, fs, missing, None)?),
        };
        self.add(fs, node, new.as_ref(), (size, state.valid), time)
    }

    /// Cuts a file to `size` bytes, which it has.
    fn cut<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        size: u64,
        time: ExFatTimestamp,
    ) -> Result<()> {
        let keep = self.space.clusters_for(size)?;
        // Check the clusters before the entry set changes.
        let mut state = self.check(fs, node)?;
        let sizes = (size, state.valid.min(size));
        Self::store_file(fs, Rank::Erase, &mut state, sizes, time)?;
        let result = state.stream.cut(&mut self.space, fs, keep);
        // No other request uses the chain now.
        node.cursors.clear();
        *node.state.write() = state;
        result
    }

    /// Stores the sizes and the clusters in the entry set of an open file.
    fn store_file<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        rank: Rank,
        file: &mut State,
        (size, valid): (u64, u64),
        time: ExFatTimestamp,
    ) -> Result<()> {
        if let SetPlace::At(slots) = &file.place {
            let data = DataPlace {
                first: file.stream.first().filter(|_| size > 0),
                contiguous: file.stream.is_contiguous(),
                size,
                valid,
            };
            Self::edit_set(fs, rank, slots, |set| {
                set.set_data(data);
                set.set_modified(time);
                set.set_accessed(time);
                set.change_attributes(ExFatFileAttributes::ARCHIVE, ExFatFileAttributes::empty());
            })?;
        }
        (file.size, file.valid) = (size, valid);
        file.stamp = Some(time);
        Ok(())
    }
}
