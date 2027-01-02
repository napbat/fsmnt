//! Open files and their data.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::ExFatWriter;
use super::directory::Located;
use super::set::{DataPlace, EntrySet};
use super::stream::Stream;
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
pub struct ExFatHandle(Arc<()>);

/// Where the entry set of an open object is.
#[derive(Debug)]
enum SetPlace {
    /// The root directory has no entry set.
    Root,
    /// The offsets in the volume of the slots.
    At(Vec<u64>),
    Removed,
}

/// The state that all handles of one file share.
#[derive(Debug)]
pub(super) struct Node {
    handle: ExFatHandle,
    place: SetPlace,
    is_directory: bool,
    size: u64,
    /// The bytes that were written. The rest of the file reads as zeros.
    valid: u64,
    pub(super) stream: Stream,
}

impl Node {
    fn is_open(&self) -> bool {
        Arc::strong_count(&self.handle.0) > 1
    }

    pub(super) const fn is_removed(&self) -> bool {
        matches!(self.place, SetPlace::Removed)
    }

    /// Whether this is a removed file that no handle uses.
    pub(super) fn is_leftover(&self) -> bool {
        self.is_removed() && !self.is_open()
    }
}

impl ExFatWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Write + Seek>(&mut self, fs: &mut T, path: &str) -> Result<ExFatHandle> {
        let components = super::tree::components(path);
        let Some((name, parent)) = components.split_last() else {
            return Ok(self.add_node(SetPlace::Root, true, (0, 0), Stream::empty()));
        };
        let parent = self.directory(fs, parent, None)?;
        let entry = self
            .lookup(fs, &parent, name)?
            .ok_or(ExFatError::NotFound)?;
        self.open_set(entry.slots, &entry.set)
    }

    /// Opens the object of an entry set.
    pub(super) fn open_set(&mut self, slots: Vec<u64>, set: &EntrySet) -> Result<ExFatHandle> {
        if let Some(node) = self.node_at(slots[0]) {
            return Ok(node.handle.clone());
        }
        let data = set.data();
        let stream = self.stream_of(set)?;
        let sizes = (data.size, data.valid.min(data.size));
        Ok(self.add_node(SetPlace::At(slots), set.is_directory(), sizes, stream))
    }

    fn add_node(
        &mut self,
        place: SetPlace,
        is_directory: bool,
        (size, valid): (u64, u64),
        stream: Stream,
    ) -> ExFatHandle {
        // A removed file keeps its node until its clusters are free.
        self.nodes
            .retain(|node| node.is_open() || node.is_removed());
        let handle = ExFatHandle(Arc::new(()));
        self.nodes.push(Node {
            handle: handle.clone(),
            place,
            is_directory,
            size,
            valid,
            stream,
        });
        handle
    }

    fn node_at(&mut self, offset: u64) -> Option<&mut Node> {
        self.nodes
            .iter_mut()
            .find(|node| matches!(&node.place, SetPlace::At(slots) if slots[0] == offset))
    }

    /// Tells the handles of the object at `from` where its entry set is now.
    pub(super) fn move_node(&mut self, from: u64, to: Vec<u64>) {
        if let Some(node) = self.node_at(from) {
            node.place = SetPlace::At(to);
        }
    }

    /// Tells the handles of a directory about its new clusters.
    pub(super) fn update_directory_node(&mut self, offset: u64, stream: &Stream) {
        if let Some(node) = self.node_at(offset) {
            node.stream = stream.clone();
        }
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
        if let Some(node) = self.node_at(entry.slots[0]) {
            node.place = SetPlace::Removed;
            if node.is_open() {
                return Ok(());
            }
            self.nodes.retain(|node| !node.is_leftover());
        }
        self.stream_of(&entry.set)?.cut(&mut self.space, fs, 0)
    }

    fn node(&self, handle: &ExFatHandle) -> Result<usize> {
        self.nodes
            .iter()
            .position(|node| Arc::ptr_eq(&node.handle.0, &handle.0))
            .ok_or(ExFatError::UnknownHandle)
    }

    fn file_node(&self, handle: &ExFatHandle) -> Result<usize> {
        let index = self.node(handle)?;
        if self.nodes[index].is_directory {
            return Err(ExFatError::IsADirectory);
        }
        Ok(index)
    }

    /// Returns the size of an open file. A directory has the size of its
    /// clusters.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &ExFatHandle) -> Result<u64> {
        Ok(self.nodes[self.node(handle)?].size)
    }

    /// Lists an open directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open directory of this volume.
    pub fn dir_entries(&self, handle: &ExFatHandle) -> Result<ExFatDirEntries<'_>> {
        let node = &self.nodes[self.node(handle)?];
        if !node.is_directory {
            return Err(ExFatError::NotADirectory);
        }
        let stream = match node.place {
            SetPlace::Root => &self.root,
            _ => &node.stream,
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
    /// # Errors
    ///
    /// Returns an error if the handle is not an open file of this volume, or if
    /// the data cannot be read.
    pub fn read<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        handle: &ExFatHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let index = self.file_node(handle)?;
        let node = &mut self.nodes[index];
        let fits = |end: u64| {
            let left = end.saturating_sub(offset);
            usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()))
        };
        let (stored, count) = (fits(node.valid), fits(node.size));
        node.stream
            .read(&mut self.space, fs, offset, &mut buffer[..stored])?;
        buffer[stored..count].fill(0);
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
        self.change(fs, |volume, fs| {
            let index = volume.file_node(handle)?;
            let node = &volume.nodes[index];
            let reachable =
                u64::from(node.stream.count()) + u64::from(volume.space.bitmap.free_count());
            let end = end.min(reachable * u64::from(volume.space.cluster_size));
            let count = end
                .checked_sub(offset)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|&count| count > 0)
                .ok_or(ExFatError::DiskFull)?;
            let data = &data[..count];
            let (size, valid) = (node.size.max(end), node.valid);

            let old_count = volume.extend(fs, index, size)?;
            let (node, space) = (&mut volume.nodes[index], &mut volume.space);
            let written = node
                .stream
                .clear(space, fs, valid, offset)
                .and_then(|()| node.stream.write(space, fs, offset, data))
                .and_then(|()| volume.store_node(fs, index, (size, valid.max(end)), time));
            volume.undo_growth(fs, index, old_count, written)?;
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
        self.change(fs, |volume, fs| {
            let index = volume.file_node(handle)?;
            let valid = volume.nodes[index].valid.min(size);
            if size >= volume.nodes[index].size {
                let old_count = volume.extend(fs, index, size)?;
                let stored = volume.store_node(fs, index, (size, valid), time);
                return volume.undo_growth(fs, index, old_count, stored);
            }
            let keep = volume.space.clusters_for(size)?;
            // Check the clusters before the entry set changes.
            volume.nodes[index].stream.check(&mut volume.space, fs)?;
            volume.store_node(fs, index, (size, valid), time)?;
            volume.nodes[index].stream.cut(&mut volume.space, fs, keep)
        })
    }

    /// Makes space for `size` bytes, and returns the old number of clusters.
    fn extend<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        index: usize,
        size: u64,
    ) -> Result<u32> {
        let needed = self.space.clusters_for(size)?;
        let stream = &mut self.nodes[index].stream;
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
        index: usize,
        old_count: u32,
        result: Result<()>,
    ) -> Result<()> {
        if result.is_err() {
            // Report the first error.
            let _ = self.nodes[index].stream.cut(&mut self.space, fs, old_count);
        }
        result
    }

    /// Stores the sizes and the clusters in the entry set of an open file.
    fn store_node<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        index: usize,
        (size, valid): (u64, u64),
        time: ExFatTimestamp,
    ) -> Result<()> {
        // The bitmap must have the clusters before an entry set uses them.
        self.space.flush(fs)?;
        let node = &mut self.nodes[index];
        if let SetPlace::At(slots) = &node.place {
            let data = DataPlace {
                first: node.stream.first().filter(|_| size > 0),
                contiguous: node.stream.is_contiguous(),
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
        (node.size, node.valid) = (size, valid);
        Ok(())
    }
}
