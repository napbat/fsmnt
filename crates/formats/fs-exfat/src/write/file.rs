//! Open files and their data.

use fsmnt_parser_core::io::{ChainCursor, read_chain};
use fsmnt_parser_core::memory::{Shared, Spare};
use fsmnt_parser_core::open_files::OpenFile;
use spin::RwLock;

use super::directory::Located;
use super::set::DataPlace;
use super::slots::Offsets;
use super::stream::Stream;
use super::{ExFatWriter, read_at};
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
pub(super) struct State {
    place: SetPlace,
    is_directory: bool,
    size: u64,
    /// The bytes that were written. The rest of the file reads as zeros.
    valid: u64,
    stream: Stream,
}

/// An open file or directory, which all its handles share.
///
/// An operation copies the state, and a change stores it again at its end. So
/// nobody holds the lock during I/O. Only changes store a state, and a change
/// runs alone, so nobody waits for the lock either.
pub(super) struct Node {
    state: RwLock<State>,
    /// Where the last reads were in the chain.
    cursors: Spare<ChainCursor>,
}

impl Node {
    pub(super) const fn new(
        place: SetPlace,
        is_directory: bool,
        (size, valid): (u64, u64),
        stream: Stream,
    ) -> Self {
        Self {
            state: RwLock::new(State {
                place,
                is_directory,
                size,
                valid,
                stream,
            }),
            cursors: Spare::new(),
        }
    }

    fn state(&self) -> State {
        *self.state.read()
    }

    fn store(&self, state: State) {
        *self.state.write() = state;
        self.cursors.clear();
    }

    pub(super) fn is_removed(&self) -> bool {
        matches!(self.state.read().place, SetPlace::Removed)
    }

    /// The clusters that a removed file still has.
    pub(super) fn removed_clusters(&self) -> u32 {
        let state = self.state();
        match state.place {
            SetPlace::Removed => state.stream.count(),
            _ => 0,
        }
    }

    /// Makes the handles invalid, and returns the clusters to free.
    pub(super) fn close(&self) -> Stream {
        self.set_place(SetPlace::Closed);
        self.state().stream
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
        let components = super::tree::components(path)?;
        let node = if let Some((name, parent)) = components.split_last() {
            let parent = self.directory(fs, parent, None)?;
            let entry = self
                .lookup(fs, &parent, name)?
                .ok_or(ExFatError::NotFound)?;
            let data = entry.set.data();
            Node::new(
                SetPlace::At(entry.slots),
                entry.set.is_directory(),
                (data.size, data.valid.min(data.size)),
                self.stream_of(&entry.set)?,
            )
        } else {
            Node::new(SetPlace::Root, true, (0, 0), Stream::empty())
        };
        self.open_node(Shared::try_new(node)?)
    }

    /// Opens an object, or takes the state that its other handles have.
    pub(super) fn open_node(&self, node: Shared<Node>) -> Result<ExFatHandle> {
        let place = node.state().place;
        // A removed file keeps its node until its clusters are free.
        let file = self.files.open(
            node,
            |node| node.state.read().place.is_same(&place),
            Node::is_removed,
        )?;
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

    /// Checks the clusters of an object that is about to go.
    ///
    /// A damaged chain can lead to the clusters of another file, so the object
    /// must stay until a checker repairs it.
    pub(super) fn check_clusters<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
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
        fs: &mut T,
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

    fn node<'h>(&self, handle: &'h ExFatHandle) -> Result<(&'h Node, State)> {
        self.files
            .get(&handle.0)
            .map(|node| (node, node.state()))
            .filter(|(_, state)| !matches!(state.place, SetPlace::Closed))
            .ok_or(ExFatError::UnknownHandle)
    }

    fn file_node<'h>(&self, handle: &'h ExFatHandle) -> Result<(&'h Node, State)> {
        let (node, state) = self.node(handle)?;
        if state.is_directory {
            return Err(ExFatError::IsADirectory);
        }
        Ok((node, state))
    }

    /// Returns the size of an open file. A directory has the size of its
    /// clusters.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &ExFatHandle) -> Result<u64> {
        Ok(self.node(handle)?.1.size)
    }

    /// Lists an open directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open directory of this volume.
    pub fn dir_entries(&self, handle: &ExFatHandle) -> Result<ExFatDirEntries<'_>> {
        let (_, state) = self.node(handle)?;
        if !state.is_directory {
            return Err(ExFatError::NotADirectory);
        }
        let stream = match state.place {
            SetPlace::Root => self.root,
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
        Ok(ExFatDirEntries::new(&self.exfat, clusters))
    }

    /// Reads from an open file, and returns the number of bytes. It is smaller
    /// than the buffer only at the end of the file.
    ///
    /// Many threads can read at the same time, also from one file.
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
        let (node, state) = self.file_node(handle)?;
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
        if stream.is_contiguous() {
            // The volume must also have the last cluster.
            let last = first.checked_add(stream.count() - 1).ok_or(invalid)?;
            self.exfat.cluster_offset(last)?;
            read_at(fs, self.exfat.cluster_offset(first)? + offset, buffer)?;
        } else if read_chain(&self.exfat, fs, first, &node.cursors, offset, buffer)? < stored {
            return Err(invalid);
        }
        Ok(count)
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
        &mut self,
        fs: &mut T,
        handle: &ExFatHandle,
        offset: u64,
        data: &[u8],
        time: ExFatTimestamp,
    ) -> Result<usize> {
        self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|length| offset.checked_add(length))
            .ok_or(ExFatError::FileTooLarge)?;
        self.change_file(fs, handle, |volume, fs, file| {
            let reachable =
                u64::from(file.stream.count()) + u64::from(volume.space.bitmap.free_count());
            let end = end.min(reachable * u64::from(volume.space.cluster_size));
            let count = end
                .checked_sub(offset)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|&count| count > 0)
                .ok_or(ExFatError::DiskFull)?;
            let data = &data[..count];
            let (size, valid) = (file.size.max(end), file.valid);

            let old_count = volume.extend(fs, file, size)?;
            let space = &mut volume.space;
            let written = file
                .stream
                .clear(space, fs, valid, offset)
                .and_then(|()| file.stream.write(space, fs, offset, data))
                .and_then(|()| volume.store_file(fs, file, (size, valid.max(end)), time));
            volume.undo_growth(fs, file, old_count, written)?;
            Ok(count)
        })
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
        &mut self,
        fs: &mut T,
        handle: &ExFatHandle,
        size: u64,
        time: ExFatTimestamp,
    ) -> Result<()> {
        self.file_node(handle)?;
        self.change_file(fs, handle, |volume, fs, file| {
            let valid = file.valid.min(size);
            if size >= file.size {
                let old_count = volume.extend(fs, file, size)?;
                let stored = volume.store_file(fs, file, (size, valid), time);
                return volume.undo_growth(fs, file, old_count, stored);
            }
            let keep = volume.space.clusters_for(size)?;
            // Check the clusters before the entry set changes.
            file.stream.check(&mut volume.space, fs)?;
            volume.store_file(fs, file, (size, valid), time)?;
            file.stream.cut(&mut volume.space, fs, keep)
        })
    }

    /// Runs a change of one open file, and stores its state for the handles.
    fn change_file<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut T,
        handle: &ExFatHandle,
        operation: impl FnOnce(&mut Self, &mut T, &mut State) -> Result<R>,
    ) -> Result<R> {
        self.change(fs, |volume, fs| {
            let (node, mut state) = volume.file_node(handle)?;
            let result = operation(volume, fs, &mut state);
            // A failed change can have made the stream longer or shorter.
            node.store(state);
            result
        })
    }

    /// Makes space for `size` bytes, and returns the old number of clusters.
    fn extend<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        size: u64,
    ) -> Result<u32> {
        let needed = self.space.clusters_for(size)?;
        let stream = &mut file.stream;
        stream.check(&mut self.space, fs)?;
        let old_count = stream.count();
        if let Some(missing) = needed.checked_sub(old_count).filter(|&count| count > 0) {
            stream.grow(&mut self.space, fs, missing, false)?;
        }
        Ok(old_count)
    }

    /// Gives the new clusters back if the change after [`extend`](Self::extend)
    /// failed.
    fn undo_growth<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        old_count: u32,
        result: Result<()>,
    ) -> Result<()> {
        if result.is_err() {
            // Report the first error.
            let _ = file.stream.cut(&mut self.space, fs, old_count);
        }
        result
    }

    /// Stores the sizes and the clusters in the entry set of an open file.
    fn store_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        (size, valid): (u64, u64),
        time: ExFatTimestamp,
    ) -> Result<()> {
        // The bitmap must have the clusters before an entry set uses them.
        self.space.flush(fs)?;
        if let SetPlace::At(slots) = &file.place {
            let data = DataPlace {
                first: file.stream.first().filter(|_| size > 0),
                contiguous: file.stream.is_contiguous(),
                size,
                valid,
            };
            Self::edit_set(fs, slots, |set| {
                set.set_data(data);
                set.set_modified(time);
                set.set_accessed(time);
                set.change_attributes(ExFatFileAttributes::ARCHIVE, ExFatFileAttributes::empty());
            })?;
        }
        (file.size, file.valid) = (size, valid);
        Ok(())
    }
}
