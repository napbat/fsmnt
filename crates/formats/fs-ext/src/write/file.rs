//! Open files, and the reads of their data.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank};
use spin::Mutex;

use super::metadata::{Metadata, View};
use super::{ExtWriter, path, read_at};
use crate::error::{ExtError, Result};
use crate::file::Mapping;
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek};
use crate::traverse::ExtRawDirEntry;
use crate::xattr::Xattr;

/// An open file or directory of an [`ExtWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The
/// blocks of a removed file become free when its last handle is gone.
#[derive(Clone, Debug)]
pub struct ExtHandle(pub(super) OpenFile<Node>);

/// The state that all handles of one file share.
pub(super) struct Node {
    pub(super) inode: u32,
    /// A request for the data shares it. A request that frees blocks of the file
    /// or that moves its data has it alone.
    pub(super) data: Lock<()>,
    /// A request that gives blocks to the file or that changes its size has it.
    /// It fills the blocks around its bytes, and a request for the same block
    /// must come after that.
    pub(super) growth: Lock<()>,
    /// Whether no name leads to the file.
    removed: AtomicBool,
    /// Whether a thread frees the file.
    claimed: AtomicBool,
    /// Whether its blocks are free.
    freed: AtomicBool,
    /// The way to the data. Each change of the inode clears it.
    map: Mutex<Option<FileMap>>,
}

/// What a request for data needs from the inode.
#[derive(Clone, Copy)]
pub(super) struct FileMap {
    pub(super) size: u64,
    pub(super) mapping: Mapping,
}

impl FileMap {
    pub(super) fn is_inline(&self) -> bool {
        self.mapping.flags.contains(InodeFlags::INLINE_DATA_FL)
    }

    /// Whether the data is in blocks as it is.
    fn is_plain(&self) -> bool {
        !self
            .mapping
            .flags
            .intersects(InodeFlags::INLINE_DATA_FL | InodeFlags::ENCRYPT_FL | InodeFlags::VERITY_FL)
    }
}

/// A part of a read: a part of the buffer, and its place on the volume.
#[derive(Clone, Copy, Default)]
struct Piece {
    start: usize,
    length: usize,
    place: u64,
}

impl ExtWriter {
    /// Opens a file or directory. It does not follow symbolic links.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Seek>(&self, fs: &mut T, path: impl AsRef<[u8]>) -> Result<ExtHandle> {
        // No removal can come between the search and the new handle.
        let metadata = self.metadata.share();
        let number = path::find(&self.ext, &mut View::new(fs, &*metadata), path.as_ref())?;
        self.add_file(number)
    }

    /// Returns a handle of an inode. The caller has the lock of the metadata.
    pub(super) fn add_file(&self, inode: u32) -> Result<ExtHandle> {
        let node = Shared::try_new(Node {
            inode,
            data: Lock::new(self.locks, LockRank::File, ())?,
            growth: Lock::new(self.locks, LockRank::FileGrowth, ())?,
            removed: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            freed: AtomicBool::new(false),
            map: Mutex::new(None),
        })?;
        let is_same = |other: &Node| other.inode == inode && !other.is_removed();
        // A removed file stays until its blocks are free.
        let must_stay = |other: &Node| other.is_left();
        Ok(ExtHandle(self.files.open(node, is_same, must_stay)?))
    }

    /// Whether a handle of an inode exists.
    pub(super) fn is_open(&self, inode: u32) -> bool {
        let mut found = false;
        self.files.for_each(|node, is_open| {
            found |= is_open && node.inode == inode && !node.is_removed();
        });
        found
    }

    pub(super) fn has_removed_files(&self) -> bool {
        let mut found = false;
        self.files.for_each(|node, _| {
            found |= node.is_left();
        });
        found
    }

    /// Returns a removed file that no handle uses. The caller must free it, and
    /// call [`end_leftover`](Self::end_leftover).
    pub(super) fn take_leftover(&self) -> Option<u32> {
        let mut found = None;
        self.files.for_each(|node, is_open| {
            if found.is_none()
                && !is_open
                && node.is_left()
                && !node.claimed.swap(true, Ordering::AcqRel)
            {
                found = Some(node.inode);
            }
        });
        found
    }

    /// Notes whether a leftover is free now.
    pub(super) fn end_leftover(&self, inode: u32, is_free: bool) {
        self.files.for_each(|node, _| {
            if node.inode == inode && node.is_left() {
                node.freed.store(is_free, Ordering::Release);
                node.claimed.store(false, Ordering::Release);
            }
        });
    }

    /// Forgets the maps of inodes that changed.
    pub(super) fn forget_maps(&self, inodes: &[u32]) {
        self.files.for_each(|node, _| {
            if inodes.contains(&node.inode) {
                *node.map.lock() = None;
            }
        });
    }

    pub(super) fn node<'h>(&self, handle: &'h ExtHandle) -> Result<&'h Node> {
        self.files.get(&handle.0).ok_or(ExtError::UnknownHandle)
    }

    /// Reads the inode of an open file or directory: its size, attributes and
    /// times.
    ///
    /// Use [`read_link`](Self::read_link), [`xattr`](Self::xattr) and
    /// [`list`](Self::list) for the rest. The methods of the inode read from the
    /// source, which does not have all changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume, or if the inode
    /// cannot be read.
    pub fn inode<T: Read + Seek>(&self, fs: &mut T, handle: &ExtHandle) -> Result<ExtInode<'_>> {
        let number = self.node(handle)?.inode;
        let metadata = self.metadata.share();
        self.ext.inode(&mut View::new(fs, &*metadata), number)
    }

    /// Reads the target of an open symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not a symbolic link of this volume, or if
    /// it cannot be read.
    pub fn read_link<T: Read + Seek>(&self, fs: &mut T, handle: &ExtHandle) -> Result<Vec<u8>> {
        let number = self.node(handle)?.inode;
        let metadata = self.metadata.share();
        let mut view = View::new(fs, &*metadata);
        self.ext.inode(&mut view, number)?.read_symlink(&mut view)
    }

    /// Reads all extended attributes of an open file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume, or if the
    /// attributes cannot be read.
    pub fn xattrs<T: Read + Seek>(&self, fs: &mut T, handle: &ExtHandle) -> Result<Vec<Xattr>> {
        let number = self.node(handle)?.inode;
        let metadata = self.metadata.share();
        let mut view = View::new(fs, &*metadata);
        self.ext.inode(&mut view, number)?.xattrs(&mut view)
    }

    /// Reads one extended attribute of an open file or directory, or returns
    /// `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// See [`xattrs`](Self::xattrs).
    pub fn xattr<T: Read + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        name: &str,
    ) -> Result<Option<Vec<u8>>> {
        let number = self.node(handle)?.inode;
        let metadata = self.metadata.share();
        let mut view = View::new(fs, &*metadata);
        self.ext.inode(&mut view, number)?.xattr(&mut view, name)
    }

    /// Calls `visit` with each entry of an open directory, without `.` and `..`.
    ///
    /// Changes wait while it runs. `visit` must not use the writer.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::NotADirectory`] for a file, and an error if the handle
    /// belongs to another volume or if the directory cannot be read. Returns also
    /// the errors of `visit`, which end the list.
    pub fn list<T: Read + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        mut visit: impl FnMut(&ExtRawDirEntry<'_>) -> Result<()>,
    ) -> Result<()> {
        let number = self.node(handle)?.inode;
        let metadata = self.metadata.share();
        let mut view = View::new(fs, &*metadata);
        if !self.ext.inode(&mut view, number)?.is_directory() {
            return Err(ExtError::NotADirectory { inode: number });
        }
        let mut entries = self.ext.directory_at(number).raw_entries(&mut view)?;
        while let Some(entry) = entries.try_next(&mut view)? {
            visit(&entry)?;
        }
        Ok(())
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
        handle: &ExtHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        /// A read of more pieces finds the next ones later.
        const PIECES: usize = 8;

        let node = self.node(handle)?;
        // No other request frees blocks of the file now.
        let _data = node.data.share();
        let mut wanted = None;
        let mut done = 0;
        loop {
            let mut pieces = [Piece::default(); PIECES];
            let mut used = 0;
            let count = {
                let metadata = self.metadata.share();
                let map = self.file_map(&metadata, fs, node)?;
                if !map.is_plain() {
                    return self.read_special(&metadata, fs, node.inode, offset, buffer);
                }
                let left = map.size.saturating_sub(offset);
                let count = *wanted.get_or_insert_with(|| {
                    usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()))
                });
                while done < count && used < PIECES {
                    let rest = &mut buffer[done..count];
                    let position = offset + done as u64;
                    let (length, place) = self.find_piece(&metadata, fs, &map, position, rest)?;
                    if let Some(place) = place {
                        let last = pieces[..used].last_mut().filter(|last| {
                            last.start + last.length == done
                                && last.place + last.length as u64 == place
                        });
                        if let Some(last) = last {
                            last.length += length;
                        } else {
                            pieces[used] = Piece {
                                start: done,
                                length,
                                place,
                            };
                            used += 1;
                        }
                    }
                    done += length;
                }
                count
            };
            for piece in &pieces[..used] {
                let part = &mut buffer[piece.start..piece.start + piece.length];
                read_at(fs, piece.place, part)?;
            }
            if done == count {
                return Ok(count);
            }
        }
    }

    /// Returns the length of the next part of the file, and its place on the
    /// volume. If it has none, `buffer` gets its bytes: a hole, or a block that is
    /// not in its place yet.
    fn find_piece<T: Read + Seek>(
        &self,
        metadata: &Metadata,
        fs: &mut T,
        map: &FileMap,
        position: u64,
        buffer: &mut [u8],
    ) -> Result<(usize, Option<u64>)> {
        let block_size = u64::from(self.ext.block_size());
        let block = position / block_size;
        let logical = u32::try_from(block).map_err(|_| ExtError::BlockOutOfRange { block })?;
        let in_block = position % block_size;
        let place = map
            .mapping
            .place(&self.ext, &mut View::new(fs, metadata), logical)?;
        let length = |blocks: u64| {
            let bytes = blocks * block_size - in_block;
            usize::try_from(bytes).map_or(buffer.len(), |bytes| bytes.min(buffer.len()))
        };
        let Some((place, mut blocks)) = place else {
            let length = length(1);
            buffer[..length].fill(0);
            return Ok((length, None));
        };
        let first = place / block_size;
        match metadata.first_staged(first, blocks) {
            Some((staged, content)) if staged == first => {
                let length = length(1);
                let start = self.offset_in_block(position);
                buffer[..length].copy_from_slice(&content[start..start + length]);
                return Ok((length, None));
            }
            Some((staged, _)) => blocks = staged - first,
            None => {}
        }
        Ok((length(blocks), Some(place + in_block)))
    }

    /// Reads inline, encrypted and verified data. Nothing changes these files
    /// without the move of their data, so this can be slow.
    fn read_special<T: Read + Seek>(
        &self,
        metadata: &Metadata,
        fs: &mut T,
        number: u32,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let mut view = View::new(fs, metadata);
        let file = self.ext.inode(&mut view, number)?.open_file()?;
        file.into_positioned()
            .read_at(&self.ext, &mut view, offset, buffer)
    }

    /// Returns the way to the data of a file.
    pub(super) fn file_map<T: Read + Seek>(
        &self,
        metadata: &Metadata,
        fs: &mut T,
        node: &Node,
    ) -> Result<FileMap> {
        if let Some(map) = *node.map.lock() {
            return Ok(map);
        }
        let inode = self.ext.inode(&mut View::new(fs, metadata), node.inode)?;
        check_file(&inode)?;
        let map = FileMap {
            size: inode.size(),
            mapping: inode.mapping(),
        };
        // A change needs the lock of the metadata alone, so the map is new.
        *node.map.lock() = Some(map);
        Ok(map)
    }

    /// The place of a byte of a file in its block.
    pub(super) fn offset_in_block(&self, position: u64) -> usize {
        let offset = position % u64::from(self.ext.block_size());
        usize::try_from(offset).expect("the size of a block fits in memory")
    }
}

impl Node {
    pub(super) fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    /// Whether the file has no name, but still its blocks.
    fn is_left(&self) -> bool {
        self.is_removed() && !self.freed.load(Ordering::Acquire)
    }

    pub(super) fn mark_removed(&self) {
        self.removed.store(true, Ordering::Release);
    }
}

fn check_file(inode: &ExtInode<'_>) -> Result<()> {
    let number = inode.inode_number();
    if inode.is_directory() {
        return Err(ExtError::IsADirectory { inode: number });
    }
    if !inode.is_regular_file() {
        return Err(ExtError::NotAFile { inode: number });
    }
    Ok(())
}
