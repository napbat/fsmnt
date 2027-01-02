//! Open files and their data.

use alloc::sync::Arc;

use super::FatWriter;
use super::chain::Chain;
use super::directory::Located;
use super::slots::Directory;
use crate::dir_entry::{DirFileEntryData, FatAttributes, FatDirEntries};
use crate::error::{FatError, Result};
use crate::io::{Read, Seek, Write};
use crate::time::FatTime;

/// An open file or directory of a [`FatWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The
/// clusters of a removed file become free when its last handle is gone.
#[derive(Clone, Debug)]
pub struct FatHandle(Arc<()>);

/// Where the entry of an open object is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryPlace {
    /// The root directory has no entry.
    Root,
    /// The offset in the volume of the short entry. It identifies the object,
    /// because an empty file has no cluster.
    At(u64),
    Removed,
}

/// The state that all handles of one file share.
#[derive(Debug)]
pub(super) struct Node {
    handle: FatHandle,
    place: EntryPlace,
    is_directory: bool,
    size: u32,
    pub(super) chain: Chain,
}

impl Node {
    fn is_open(&self) -> bool {
        Arc::strong_count(&self.handle.0) > 1
    }

    pub(super) fn is_removed(&self) -> bool {
        self.place == EntryPlace::Removed
    }

    /// Whether this is a removed file that no handle uses.
    pub(super) fn is_leftover(&self) -> bool {
        self.is_removed() && !self.is_open()
    }
}

impl FatWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Write + Seek>(&mut self, fs: &mut T, path: &str) -> Result<FatHandle> {
        let components = super::tree::components(path);
        let Some((name, parent)) = components.split_last() else {
            let first = match self.root() {
                Directory::FixedRoot => None,
                Directory::Chain(first) => Some(first),
            };
            return Ok(self.add_node(EntryPlace::Root, true, 0, first));
        };
        let parent = self.directory(fs, parent, None)?;
        let entry = self.lookup(fs, parent, name)?.ok_or(FatError::NotFound)?;
        self.open_entry(entry.offset, &entry.data)
    }

    /// Opens the object of an entry.
    pub(super) fn open_entry(
        &mut self,
        offset: u64,
        entry: &DirFileEntryData,
    ) -> Result<FatHandle> {
        if let Some(node) = self.node_at(offset) {
            return Ok(node.handle.clone());
        }
        let first = self.first_cluster(entry)?;
        let place = EntryPlace::At(offset);
        Ok(self.add_node(place, entry.is_directory(), entry.file_size(), first))
    }

    fn add_node(
        &mut self,
        place: EntryPlace,
        is_directory: bool,
        size: u32,
        first: Option<u32>,
    ) -> FatHandle {
        // A removed file keeps its node until its clusters are free.
        self.nodes
            .retain(|node| node.is_open() || node.is_removed());
        let handle = FatHandle(Arc::new(()));
        self.nodes.push(Node {
            handle: handle.clone(),
            place,
            is_directory,
            size,
            chain: Chain::new(first),
        });
        handle
    }

    fn node_at(&mut self, offset: u64) -> Option<&mut Node> {
        self.nodes
            .iter_mut()
            .find(|node| node.place == EntryPlace::At(offset))
    }

    /// Tells the handles of the object at `from` that its entry is at `to` now.
    pub(super) fn move_node(&mut self, from: u64, to: u64) {
        if let Some(node) = self.node_at(from) {
            node.place = EntryPlace::At(to);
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
        match self.first_cluster(&entry.data)? {
            Some(first) => self.table.measure(fs, first).map(|_| ()),
            None => Ok(()),
        }
    }

    /// Frees the clusters of an object without an entry, or leaves them to its
    /// open handles.
    pub(super) fn release<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        entry: &Located,
    ) -> Result<()> {
        if let Some(node) = self.node_at(entry.offset) {
            node.place = EntryPlace::Removed;
            if node.is_open() {
                return Ok(());
            }
            self.nodes.retain(|node| !node.is_leftover());
        }
        match self.first_cluster(&entry.data)? {
            Some(first) => self.table.free_chain(fs, first),
            None => Ok(()),
        }
    }

    fn node(&self, handle: &FatHandle) -> Result<usize> {
        self.nodes
            .iter()
            .position(|node| Arc::ptr_eq(&node.handle.0, &handle.0))
            .ok_or(FatError::UnknownHandle)
    }

    fn file_node(&self, handle: &FatHandle) -> Result<usize> {
        let index = self.node(handle)?;
        if self.nodes[index].is_directory {
            return Err(FatError::IsADirectory);
        }
        Ok(index)
    }

    /// Returns the size of an open file. A directory has the size 0.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &FatHandle) -> Result<u32> {
        Ok(self.nodes[self.node(handle)?].size)
    }

    /// Lists an open directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open directory of this volume.
    pub fn dir_entries(&self, handle: &FatHandle) -> Result<FatDirEntries<'_>> {
        let node = &self.nodes[self.node(handle)?];
        if !node.is_directory {
            return Err(FatError::NotADirectory);
        }
        match (node.chain.first(), node.place) {
            (Some(first), _) => Ok(FatDirEntries::new_cluster_chain(&self.fat, first)),
            (None, EntryPlace::Root) => Ok(self.fat.root_dir_entries()),
            (None, _) => Err(FatError::InvalidCluster { cluster: 0 }),
        }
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
        handle: &FatHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let index = self.file_node(handle)?;
        let end = self.stored_end(fs, index)?;
        let left = end.saturating_sub(offset);
        let count = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let volume = (&self.fat, &mut self.table);
        self.nodes[index]
            .chain
            .read(volume, fs, offset, &mut buffer[..count])?;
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
    /// Returns [`FatError::DiskFull`] or [`FatError::FileTooLarge`] if the file
    /// cannot grow, and an error if the handle is not an open file of this
    /// volume or if a write fails.
    pub fn write<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        handle: &FatHandle,
        offset: u64,
        data: &[u8],
        time: FatTime,
    ) -> Result<usize> {
        self.file_node(handle)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|length| offset.checked_add(length))
            .and_then(|end| u32::try_from(end).ok())
            .ok_or(FatError::FileTooLarge)?;
        self.change(fs, |volume, fs| {
            let index = volume.file_node(handle)?;
            let end = volume.reachable_end(fs, index, end)?;
            let count = u64::from(end)
                .checked_sub(offset)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|&count| count > 0)
                .ok_or(FatError::DiskFull)?;
            let data = &data[..count];
            let size = volume.nodes[index].size.max(end);
            volume.extend(fs, index, end, |volume, fs, stored| {
                let node = &mut volume.nodes[index];
                let fat = &volume.fat;
                node.chain
                    .clear((fat, &mut volume.table), fs, stored, offset)?;
                node.chain.write((fat, &mut volume.table), fs, offset, data)
            })?;
            volume.store_node(fs, index, size, time)?;
            Ok(data.len())
        })
    }

    /// Cuts an open file to `size` bytes, or extends it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        handle: &FatHandle,
        size: u64,
        time: FatTime,
    ) -> Result<()> {
        self.file_node(handle)?;
        let size = u32::try_from(size).map_err(|_| FatError::FileTooLarge)?;
        self.change(fs, |volume, fs| {
            let index = volume.file_node(handle)?;
            if u64::from(size) > volume.stored_end(fs, index)? {
                volume.extend(fs, index, size, |volume, fs, stored| {
                    volume.nodes[index].chain.clear(
                        (&volume.fat, &mut volume.table),
                        fs,
                        stored,
                        u64::from(size),
                    )
                })?;
                return volume.store_node(fs, index, size, time);
            }
            let keep = volume.cluster_count(size);
            volume.store_node(fs, index, size, time)?;
            volume.nodes[index].chain.cut(&mut volume.table, fs, keep)
        })
    }

    fn cluster_count(&self, size: u32) -> u32 {
        size.div_ceil(self.fat.cluster_size())
    }

    /// The end of the data: the size, unless the chain is too short for it.
    fn stored_end<T: Read + Write + Seek>(&mut self, fs: &mut T, index: usize) -> Result<u64> {
        let node = &mut self.nodes[index];
        let clusters = node.chain.len(&mut self.table, fs)?;
        let space = u64::from(clusters) * u64::from(self.fat.cluster_size());
        Ok(space.min(u64::from(node.size)))
    }

    /// The largest end up to `end` that the free clusters permit.
    fn reachable_end<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        index: usize,
        end: u32,
    ) -> Result<u32> {
        let clusters = self.nodes[index].chain.len(&mut self.table, fs)?;
        let clusters = u64::from(clusters) + u64::from(self.table.free_count());
        let space = clusters * u64::from(self.fat.cluster_size());
        Ok(u32::try_from(space).map_or(end, |space| space.min(end)))
    }

    /// Makes space for `size` bytes and calls `fill` with the old end of the
    /// data. If that fails, the file gives the new space back.
    fn extend<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        index: usize,
        size: u32,
        fill: impl FnOnce(&mut Self, &mut T, u64) -> Result<()>,
    ) -> Result<()> {
        let stored = self.stored_end(fs, index)?;
        let needed = self.cluster_count(size);
        let node = &mut self.nodes[index];
        let old_count = node.chain.len(&mut self.table, fs)?;
        if needed > old_count {
            node.chain.grow(&mut self.table, fs, needed - old_count)?;
        }
        let result = fill(self, fs, stored);
        if result.is_err() {
            // Report the first error.
            let _ = self.nodes[index].chain.cut(&mut self.table, fs, old_count);
        }
        result
    }

    /// Stores the size and the first cluster in the entry of an open file.
    fn store_node<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        index: usize,
        size: u32,
        time: FatTime,
    ) -> Result<()> {
        // The clusters must belong to the chain before the entry uses them.
        self.table.flush(fs)?;
        let node = &mut self.nodes[index];
        if let EntryPlace::At(offset) = node.place {
            let first = node.chain.first().filter(|_| size > 0);
            Self::edit_entry(fs, offset, |entry| {
                entry.file_size = size.into();
                entry.set_first_cluster(first);
                entry.set_modified(time);
                entry.access_date = time.raw_date().into();
                entry.attributes |= FatAttributes::ARCHIVE.bits();
            })?;
        }
        node.size = size;
        Ok(())
    }
}
