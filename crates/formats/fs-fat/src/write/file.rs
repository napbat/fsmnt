//! Open files and their data.

use fsmnt_parser_core::io::ChainCursor;
use fsmnt_parser_core::memory::{Shared, Spare};
use fsmnt_parser_core::open_files::OpenFile;
use spin::RwLock;

use super::FatWriter;
use super::chain::Chain;
use super::directory::Located;
use super::slots::Directory;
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
}

/// What an operation must know about a file.
#[derive(Clone, Copy, Debug)]
pub(super) struct State {
    place: EntryPlace,
    is_directory: bool,
    size: u32,
    chain: Chain,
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
        place: EntryPlace,
        is_directory: bool,
        size: u32,
        first: Option<u32>,
    ) -> Self {
        Self {
            state: RwLock::new(State {
                place,
                is_directory,
                size,
                chain: Chain::new(first),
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
        self.state().place == EntryPlace::Removed
    }

    /// The clusters that a removed file still has.
    pub(super) fn removed_clusters(&self) -> u32 {
        let state = self.state();
        match state.place {
            EntryPlace::Removed => state.chain.known_len().unwrap_or(0),
            _ => 0,
        }
    }

    /// Makes the handles invalid, and returns the clusters to free.
    pub(super) fn close(&self) -> Chain {
        let state = self.state();
        self.set_place(EntryPlace::Closed);
        state.chain
    }

    fn is_at(&self, offset: u64) -> bool {
        self.state().place == EntryPlace::At(offset)
    }

    pub(super) fn set_place(&self, place: EntryPlace) {
        self.state.write().place = place;
    }
}

impl FatWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<FatHandle> {
        let components = super::tree::components(path)?;
        let node = if let Some((name, parent)) = components.split_last() {
            let parent = self.directory(fs, parent, None)?;
            let entry = self.lookup(fs, parent, name)?.ok_or(FatError::NotFound)?;
            Node::new(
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
            Node::new(EntryPlace::Root, true, 0, first)
        };
        self.open_node(Shared::try_new(node)?)
    }

    /// Opens an object, or takes the state that its other handles have.
    pub(super) fn open_node(&self, node: Shared<Node>) -> Result<FatHandle> {
        let place = node.state().place;
        // A removed file keeps its node until its clusters are free.
        let file = self
            .files
            .open(node, |node| node.state().place == place, Node::is_removed)?;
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

    /// Checks the clusters of an object that is about to go.
    ///
    /// A damaged chain can lead to the clusters of another file, so the object
    /// must stay until a checker repairs it.
    pub(super) fn check_clusters<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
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
        fs: &mut T,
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

    fn node<'h>(&self, handle: &'h FatHandle) -> Result<(&'h Node, State)> {
        self.files
            .get(&handle.0)
            .map(|node| (node, node.state()))
            .filter(|(_, state)| state.place != EntryPlace::Closed)
            .ok_or(FatError::UnknownHandle)
    }

    fn file_node<'h>(&self, handle: &'h FatHandle) -> Result<(&'h Node, State)> {
        let (node, state) = self.node(handle)?;
        if state.is_directory {
            return Err(FatError::IsADirectory);
        }
        Ok((node, state))
    }

    /// Returns the size of an open file. A directory has the size 0.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &FatHandle) -> Result<u32> {
        Ok(self.node(handle)?.1.size)
    }

    /// Lists an open directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open directory of this volume.
    pub fn dir_entries(&self, handle: &FatHandle) -> Result<FatDirEntries<'_>> {
        let (_, state) = self.node(handle)?;
        if !state.is_directory {
            return Err(FatError::NotADirectory);
        }
        match (state.chain.first(), state.place) {
            (Some(first), _) => Ok(FatDirEntries::new_cluster_chain(&self.fat, first)),
            (None, EntryPlace::Root) => Ok(self.fat.root_dir_entries()),
            (None, _) => Err(FatError::InvalidCluster { cluster: 0 }),
        }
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
        handle: &FatHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let (node, state) = self.file_node(handle)?;
        let content = Content {
            geometry: self.fat.file_geometry(),
            first_cluster: state.chain.first(),
            size: u64::from(state.size),
        };
        content.read_at(fs, &node.cursors, offset, buffer)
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
        self.change_file(fs, handle, |volume, fs, file| {
            let end = volume.reachable_end(fs, file, end)?;
            let count = u64::from(end)
                .checked_sub(offset)
                .and_then(|count| usize::try_from(count).ok())
                .filter(|&count| count > 0)
                .ok_or(FatError::DiskFull)?;
            let data = &data[..count];
            let size = file.size.max(end);
            volume.extend(fs, file, end, |volume, fs, file, stored| {
                let fat = &volume.fat;
                let chain = &mut file.chain;
                chain.clear((fat, &mut volume.table), fs, stored, offset)?;
                chain.write((fat, &mut volume.table), fs, offset, data)
            })?;
            volume.store_file(fs, file, size, time)?;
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
        self.change_file(fs, handle, |volume, fs, file| {
            if u64::from(size) > volume.stored_end(fs, file)? {
                volume.extend(fs, file, size, |volume, fs, file, stored| {
                    let table = (&volume.fat, &mut volume.table);
                    file.chain.clear(table, fs, stored, u64::from(size))
                })?;
                return volume.store_file(fs, file, size, time);
            }
            let keep = volume.cluster_count(size);
            volume.store_file(fs, file, size, time)?;
            file.chain.cut(&mut volume.table, fs, keep)
        })
    }

    /// Runs a change of one open file, and stores its state for the handles.
    fn change_file<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut T,
        handle: &FatHandle,
        operation: impl FnOnce(&mut Self, &mut T, &mut State) -> Result<R>,
    ) -> Result<R> {
        self.change(fs, |volume, fs| {
            let (node, mut state) = volume.file_node(handle)?;
            let result = operation(volume, fs, &mut state);
            // A failed change can have made the chain longer or shorter.
            node.store(state);
            result
        })
    }

    fn cluster_count(&self, size: u32) -> u32 {
        size.div_ceil(self.fat.cluster_size())
    }

    /// The end of the data: the size, unless the chain is too short for it.
    fn stored_end<T: Read + Write + Seek>(&mut self, fs: &mut T, file: &mut State) -> Result<u64> {
        let clusters = file.chain.len(&mut self.table, fs)?;
        let space = u64::from(clusters) * u64::from(self.fat.cluster_size());
        Ok(space.min(u64::from(file.size)))
    }

    /// The largest end up to `end` that the free clusters permit.
    fn reachable_end<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        end: u32,
    ) -> Result<u32> {
        let clusters = file.chain.len(&mut self.table, fs)?;
        let clusters = u64::from(clusters) + u64::from(self.table.free_count());
        let space = clusters * u64::from(self.fat.cluster_size());
        Ok(u32::try_from(space).map_or(end, |space| space.min(end)))
    }

    /// Makes space for `size` bytes and calls `store` with the old end of the
    /// data. If that fails, the file gives the new space back.
    fn extend<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        size: u32,
        store: impl FnOnce(&mut Self, &mut T, &mut State, u64) -> Result<()>,
    ) -> Result<()> {
        let stored = self.stored_end(fs, file)?;
        let needed = self.cluster_count(size);
        let old_count = file.chain.len(&mut self.table, fs)?;
        if needed > old_count {
            file.chain.grow(&mut self.table, fs, needed - old_count)?;
        }
        let result = store(self, fs, file, stored);
        if result.is_err() {
            // Report the first error.
            let _ = file.chain.cut(&mut self.table, fs, old_count);
        }
        result
    }

    /// Stores the size and the first cluster in the entry of an open file.
    fn store_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        file: &mut State,
        size: u32,
        time: FatTime,
    ) -> Result<()> {
        // The clusters must belong to the chain before the entry uses them.
        self.table.flush(fs)?;
        if let EntryPlace::At(offset) = file.place {
            let first = file.chain.first().filter(|_| size > 0);
            Self::edit_entry(fs, offset, |entry| {
                entry.file_size = size.into();
                entry.set_first_cluster(first);
                entry.set_modified(time);
                entry.access_date = time.raw_date().into();
                entry.attributes |= FatAttributes::ARCHIVE.bits();
            })?;
        }
        file.size = size;
        Ok(())
    }
}
