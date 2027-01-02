//! Open files, and the reads of their data.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use fsmnt_parser_core::memory::{Shared, try_box_with, try_resize, try_zeroed};
use fsmnt_parser_core::open_files::OpenFile;
use fsmnt_parser_core::sync::{Lock, LockRank};

use super::BtrfsWriter;
use super::device::Volume;
use super::extents::{FileId, is_plain};
use super::inode::{check_directory, flags};
use super::space::{Extent, UseGuard};
use crate::file::compression::{DecodeScratch, decompress_into};
use crate::io::{ReadAt, WriteAt};
use crate::item::raw::RawInodeItem;
use crate::item::{
    Compression, DIR_INDEX_KEY, ExtentKind, FileExtent, INODE_ITEM_KEY, ROOT_ITEM_KEY,
    parse_directory_entry,
};
use crate::{BtrfsError, BtrfsFileType, BtrfsInode, Result};

/// The bytes that one part of a read has at most. It limits the memory for checksums.
const READ_BYTES: usize = 1 << 20;

/// An open file or directory of a [`BtrfsWriter`].
///
/// The handle stays valid after a move, and after the file is removed. The space of a
/// removed file becomes free when its last handle is gone.
#[derive(Clone, Debug)]
pub struct BtrfsHandle(pub(super) OpenFile<Node>);

/// The state that all handles of one file share.
pub(super) struct Node {
    pub(super) file: FileId,
    /// A write of whole sectors shares it. A write that keeps a part of a sector, and a
    /// change of the size, have it alone. A read does not need it.
    pub(super) data: Lock<()>,
    /// Whether no name leads to the file.
    removed: AtomicBool,
    /// Whether a thread frees the file.
    claimed: AtomicBool,
    /// Whether its space is free.
    freed: AtomicBool,
}

impl Node {
    fn is_removed(&self) -> bool {
        self.removed.load(Ordering::Acquire)
    }

    /// Whether the file has no name, but still its items.
    fn is_left(&self) -> bool {
        self.is_removed() && !self.freed.load(Ordering::Acquire)
    }

    pub(super) fn mark_removed(&self) {
        self.removed.store(true, Ordering::Release);
    }
}

/// An entry of a directory.
#[derive(Clone, Copy, Debug)]
pub struct BtrfsListEntry<'a> {
    name: &'a [u8],
    file_type: BtrfsFileType,
    object_id: u64,
    index: u64,
    is_subvolume: bool,
}

impl BtrfsListEntry<'_> {
    /// The name, which can have any bytes but `/` and zero.
    #[must_use]
    pub const fn name(&self) -> &[u8] {
        self.name
    }

    /// The kind of the file.
    #[must_use]
    pub const fn file_type(&self) -> BtrfsFileType {
        self.file_type
    }

    /// The number of the inode, or of the subvolume if it is the root of one.
    #[must_use]
    pub const fn object_id(&self) -> u64 {
        self.object_id
    }

    /// Whether the name leads to the root of a subvolume.
    #[must_use]
    pub const fn is_subvolume(&self) -> bool {
        self.is_subvolume
    }

    /// The place of the name in the directory. It does not change while the name is
    /// there, and the list has the names in this order.
    #[must_use]
    pub const fn index(&self) -> u64 {
        self.index
    }
}

/// Where the next bytes of a read are.
enum Source {
    /// The buffer has them.
    Ready,
    /// They are on the devices as they are, from this logical address.
    Disk { logical: u64, sums: Vec<u8> },
    /// They begin at this offset of a compressed extent.
    Encoded {
        extent: FileExtent,
        offset: usize,
        sums: Vec<u8>,
    },
}

/// The next part of a read.
struct Part {
    length: usize,
    source: Source,
}

/// The last extent that a request decoded, and the memory of the decoder.
#[derive(Default)]
pub(super) struct Decoder {
    /// The address of the extent.
    logical: u64,
    data: Vec<u8>,
    encoded: Vec<u8>,
    scratch: DecodeScratch,
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Opens a file or directory. It does not follow symbolic links.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open(&self, path: impl AsRef<[u8]>) -> Result<BtrfsHandle> {
        // No removal can come between the search and the new handle.
        let metadata = self.metadata.share();
        let view = metadata.view(&self.volume);
        let file = self.find(view, path.as_ref())?;
        view.inode(file)?;
        self.add_file(file)
    }

    /// Returns a handle of a file. The caller has the lock of the metadata.
    pub(super) fn add_file(&self, file: FileId) -> Result<BtrfsHandle> {
        let node = Shared::try_new(Node {
            file,
            data: Lock::new(self.locks, LockRank::File, ())?,
            removed: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            freed: AtomicBool::new(false),
        })?;
        let is_same = |other: &Node| other.file == file && !other.is_removed();
        // A removed file stays until its space is free.
        Ok(BtrfsHandle(self.files.open(
            node,
            is_same,
            Node::is_left,
        )?))
    }

    /// Whether a handle of a file exists.
    pub(super) fn is_open(&self, file: FileId) -> bool {
        let mut found = false;
        self.files.for_each(|node, is_open| {
            found |= is_open && node.file == file && !node.is_removed();
        });
        found
    }

    /// Returns a removed file that no handle uses. The caller must free it, and call
    /// [`end_leftover`](Self::end_leftover).
    pub(super) fn take_leftover(&self) -> Option<FileId> {
        let mut found = None;
        self.files.for_each(|node, is_open| {
            if found.is_none()
                && !is_open
                && node.is_left()
                && !node.claimed.swap(true, Ordering::AcqRel)
            {
                found = Some(node.file);
            }
        });
        found
    }

    /// Notes whether a leftover is free now.
    pub(super) fn end_leftover(&self, file: FileId, is_free: bool) {
        self.files.for_each(|node, _| {
            if node.file == file && node.is_left() {
                node.freed.store(is_free, Ordering::Release);
                node.claimed.store(false, Ordering::Release);
            }
        });
    }

    pub(super) fn node<'h>(&self, handle: &'h BtrfsHandle) -> Result<&'h Node> {
        self.files.get(&handle.0).ok_or(BtrfsError::UnknownHandle)
    }

    /// Returns the number of the inode of an open file, and that of its subvolume.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn numbers(&self, handle: &BtrfsHandle) -> Result<(u64, u64)> {
        let file = self.node(handle)?.file;
        Ok((file.inode, file.tree))
    }

    /// Reads the inode of an open file or directory: its size, attributes and times.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume, or if the inode cannot
    /// be read.
    pub fn inode(&self, handle: &BtrfsHandle) -> Result<BtrfsInode> {
        let file = self.node(handle)?.file;
        let metadata = self.metadata.share();
        let view = metadata.view(&self.volume);
        let root = view.root(file.tree)?;
        let key = file.key(INODE_ITEM_KEY, 0);
        let found = view.get(&root, key)?.ok_or(BtrfsError::NotFound)?;
        BtrfsInode::parse(key, found.data(), metadata.generation)
    }

    /// Reads the target of an open symbolic link.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotAFile`] if the handle is not a symbolic link, and an
    /// error if it cannot be read.
    pub fn read_link(&self, handle: &BtrfsHandle) -> Result<Vec<u8>> {
        let inode = self.inode(handle)?;
        if !inode.file_type().is_symbolic_link() {
            return Err(BtrfsError::NotAFile);
        }
        let sector = self.volume.geometry.sector_size;
        let size = usize::try_from(inode.size())
            .ok()
            .filter(|size| *size <= sector);
        let size = size.ok_or(BtrfsError::InvalidFileExtentRange)?;
        let mut target = try_zeroed(size)?;
        let read = self.read_file(self.node(handle)?.file, 0, &mut target)?;
        target.truncate(read);
        Ok(target)
    }

    /// Calls `visit` with each entry of an open directory, in the order of
    /// [`BtrfsListEntry::index`], from the index `first`. Zero begins at the start.
    ///
    /// Changes wait while it runs. `visit` must not use the writer.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotADirectory`] for a file, and an error if the handle
    /// belongs to another volume or if the directory cannot be read. Returns also the
    /// errors of `visit`, which end the list.
    pub fn list(
        &self,
        handle: &BtrfsHandle,
        first: u64,
        mut visit: impl FnMut(&BtrfsListEntry<'_>) -> Result<()>,
    ) -> Result<()> {
        let file = self.node(handle)?.file;
        let metadata = self.metadata.share();
        let view = metadata.view(&self.volume);
        let root = view.root(file.tree)?;
        check_directory(&view.raw_inode(&root, file.inode)?)?;
        let mut found = view.first_from(&root, file.key(DIR_INDEX_KEY, first))?;
        while let Some(item) = found {
            let key = item.key();
            if (key.object_id, key.item_type) != (file.inode, DIR_INDEX_KEY) {
                break;
            }
            let (entry, _) = parse_directory_entry(key, item.data(), 0)?;
            visit(&BtrfsListEntry {
                name: entry.name,
                file_type: entry.file_type,
                object_id: entry.location.object_id,
                index: key.offset,
                is_subvolume: entry.location.item_type == ROOT_ITEM_KEY,
            })?;
            found = view.after(&root, item)?;
        }
        Ok(())
    }

    /// Reads from an open file, and returns the number of bytes. It is smaller than the
    /// buffer only at the end of the file.
    ///
    /// No change waits for the read, and the read waits for no write.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open file of this volume, or if the data
    /// cannot be read.
    pub fn read(&self, handle: &BtrfsHandle, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.read_file(self.node(handle)?.file, offset, buffer)
    }

    pub(super) fn read_file(&self, file: FileId, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.read_up_to(file, None, offset, buffer)
    }

    /// Reads a file as if it ended at `end`.
    pub(super) fn read_up_to(
        &self,
        file: FileId,
        end: Option<u64>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let mut count = buffer.len();
        let mut done = 0;
        let mut is_first = true;
        while done < count || is_first {
            let position = offset + done as u64;
            let (part, left, _user) =
                self.find_part(file, end, position, &mut buffer[done..count])?;
            if is_first {
                count = usize::try_from(left).map_or(count, |left| left.min(count));
                is_first = false;
            }
            let next = (done + part.length).min(count);
            self.read_part(&part, &mut buffer[done..next])?;
            done = next;
        }
        Ok(count)
    }

    /// Finds the source of the next bytes. Returns also the number of bytes up to the end
    /// of the file, and a guard that keeps the space of the extent.
    #[inline(never)]
    fn find_part(
        &self,
        file: FileId,
        end: Option<u64>,
        position: u64,
        buffer: &mut [u8],
    ) -> Result<(Part, u64, Option<UseGuard<'_>>)> {
        let geometry = &self.volume.geometry;
        let (guard, metadata) = loop {
            let entry = self.users.begin();
            let metadata = self.metadata.share();
            if let Some(guard) = entry.enter(&metadata.space) {
                break (guard, metadata);
            }
        };
        let view = metadata.view(&self.volume);
        let root = view.root(file.tree)?;
        let raw = view.raw_inode(&root, file.inode)?;
        check_data(&raw)?;
        let size = end.unwrap_or(raw.size.get());
        let left = size.saturating_sub(position);
        let wanted = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let wanted = wanted.min(READ_BYTES);
        let mut part = Part {
            length: wanted,
            source: Source::Ready,
        };
        let mut user = None;
        // A change can have cut the file in between.
        let buffer = if position >= size {
            part.length = buffer.len();
            buffer
        } else {
            &mut buffer[..wanted]
        };
        let extent = if wanted == 0 {
            None
        } else {
            view.file_extent(&root, file.inode, position)?
        };
        let shorten = |bytes: u64| usize::try_from(bytes).map_or(wanted, |bytes| bytes.min(wanted));
        let Some(extent) = extent else {
            buffer.fill(0);
            return Ok((part, left, user));
        };
        if extent.file_offset > position {
            part.length = shorten(extent.file_offset - position);
            buffer[..part.length].fill(0);
            return Ok((part, left, user));
        }
        let inside = position - extent.file_offset;
        let has_sums = raw.flags.get() & flags::NO_DATA_SUM == 0;
        if extent.kind == ExtentKind::Inline && extent.compression == Compression::None {
            let start = usize::try_from(inside).unwrap_or(usize::MAX);
            let rest = extent.inline_data.get(start..).unwrap_or_default();
            // The rest of the sector after the data is zero.
            part.length = shorten(geometry.sector() - inside);
            let count = rest.len().min(part.length);
            buffer[..count].copy_from_slice(&rest[..count]);
            buffer[count..part.length].fill(0);
            return Ok((part, left, user));
        }
        if extent.kind != ExtentKind::Inline {
            part.length = shorten(extent.logical_bytes - inside);
            user = Some(guard);
        }
        if is_plain(&extent) {
            let logical = extent.disk_logical + extent.extent_offset + inside;
            let mut sums = Vec::new();
            if has_sums {
                let start = geometry.sector_start(logical);
                let end = geometry.sector_end(logical + part.length as u64)?;
                let length = end - start;
                let sectors = Extent {
                    logical: start,
                    length,
                };
                view.read_checksums(sectors, &mut sums)?;
            }
            part.source = Source::Disk { logical, sums };
        } else if extent.compression != Compression::None {
            let mut sums = Vec::new();
            let mut offset = inside;
            if extent.kind == ExtentKind::Inline {
                part.length = shorten(extent.ram_bytes.saturating_sub(inside));
                if part.length == 0 {
                    part.length = shorten(geometry.sector() - inside);
                    buffer[..part.length].fill(0);
                    return Ok((part, left, user));
                }
            } else {
                offset += extent.extent_offset;
                let sectors = Extent {
                    logical: extent.disk_logical,
                    length: extent.disk_bytes,
                };
                if has_sums {
                    view.read_checksums(sectors, &mut sums)?;
                }
            }
            part.source = Source::Encoded {
                offset: usize::try_from(offset).map_err(|_| BtrfsError::IntegerOverflow)?,
                extent,
                sums,
            };
        } else {
            // A hole, or space without data.
            buffer[..part.length].fill(0);
        }
        Ok((part, left, user))
    }

    fn read_part(&self, part: &Part, buffer: &mut [u8]) -> Result<()> {
        match &part.source {
            Source::Ready => Ok(()),
            Source::Disk { logical, sums } => self.volume.read_data(*logical, buffer, sums),
            Source::Encoded {
                extent,
                offset,
                sums,
            } => self.read_encoded(extent, *offset, sums, buffer),
        }
    }

    #[inline(never)]
    fn read_encoded(
        &self,
        extent: &FileExtent,
        offset: usize,
        sums: &[u8],
        buffer: &mut [u8],
    ) -> Result<()> {
        let mut decoder = match self.decoders.take() {
            Some(decoder) => decoder,
            None => try_box_with(Decoder::default)?,
        };
        let result = self.decode(&mut decoder, extent, sums).and_then(|()| {
            let data = decoder.data.get(offset..);
            let data = data.and_then(|data| data.get(..buffer.len()));
            buffer.copy_from_slice(data.ok_or(BtrfsError::InvalidFileExtentRange)?);
            Ok(())
        });
        if result.is_err() {
            decoder.logical = 0;
        }
        self.decoders.put(decoder);
        result
    }

    fn decode(&self, decoder: &mut Decoder, extent: &FileExtent, sums: &[u8]) -> Result<()> {
        let is_inline = extent.kind == ExtentKind::Inline;
        // The writer makes no compressed extents, so each address has only one.
        if !is_inline && decoder.logical == extent.disk_logical {
            return Ok(());
        }
        decoder.logical = 0;
        let encoded = if is_inline {
            &extent.inline_data
        } else {
            let length = usize::try_from(extent.disk_bytes);
            let length = length.map_err(|_| BtrfsError::IntegerOverflow)?;
            try_resize(&mut decoder.encoded, length)?;
            decoder.encoded.truncate(length);
            self.volume
                .read_data(extent.disk_logical, &mut decoder.encoded, sums)?;
            &decoder.encoded
        };
        let sector_size = u32::try_from(self.volume.geometry.sector_size)
            .map_err(|_| BtrfsError::IntegerOverflow)?;
        decompress_into(
            extent.disk_logical,
            encoded,
            extent.compression,
            extent.ram_bytes,
            sector_size,
            &mut decoder.scratch,
            &mut decoder.data,
        )?;
        decoder.logical = extent.disk_logical;
        Ok(())
    }
}

/// Checks that an inode has data: a file or a symbolic link.
pub(super) fn check_data(raw: &RawInodeItem) -> Result<()> {
    let file_type = super::inode::file_type(raw);
    if file_type.is_directory() {
        return Err(BtrfsError::IsADirectory);
    }
    if !file_type.has_file_data() {
        return Err(BtrfsError::NotAFile);
    }
    Ok(())
}

impl<R: ReadAt + WriteAt> Volume<R> {
    /// Reads data from a logical address. `sums` has the checksums of its sectors, or
    /// nothing if the file has none.
    pub(super) fn read_data(&self, logical: u64, buffer: &mut [u8], sums: &[u8]) -> Result<()> {
        if sums.is_empty() {
            return self.read_any_copy(logical, buffer);
        }
        let size = self.geometry.sector_size;
        let one = self.geometry.checksum.size();
        let skip = self.geometry.in_sector(logical);
        let mut sums = sums;
        let mut buffer = buffer;
        let mut logical = logical;
        if skip > 0 || buffer.len() < size {
            let count = (size - skip).min(buffer.len());
            let (part, rest) = buffer.split_at_mut(count);
            let sector = self.read_sector(logical - skip as u64, &sums[..one])?;
            part.copy_from_slice(&sector[skip..skip + count]);
            buffer = rest;
            sums = &sums[one..];
            logical += count as u64;
        }
        let whole = buffer.len() / size;
        let (middle, tail) = buffer.split_at_mut(whole * size);
        let (middle_sums, tail_sums) = sums.split_at(whole * one);
        self.read_sectors(logical, middle, middle_sums)?;
        if !tail.is_empty() {
            let sector = self.read_sector(logical + middle.len() as u64, tail_sums)?;
            tail.copy_from_slice(&sector[..tail.len()]);
        }
        Ok(())
    }

    fn read_sector(&self, logical: u64, sum: &[u8]) -> Result<Vec<u8>> {
        let mut sector = try_zeroed(self.geometry.sector_size)?;
        self.read_sectors(logical, &mut sector, sum)?;
        Ok(sector)
    }

    /// Reads whole sectors. A sector with a wrong checksum comes from another copy.
    #[inline(never)]
    fn read_sectors(&self, logical: u64, buffer: &mut [u8], sums: &[u8]) -> Result<()> {
        if buffer.is_empty() {
            return Ok(());
        }
        let size = self.geometry.sector_size;
        let checksum = self.geometry.checksum;
        let has_first = self.read_copy(logical, buffer, 0).is_ok();
        for (index, sector) in buffer.chunks_exact_mut(size).enumerate() {
            let sum = sums
                .get(index * checksum.size()..)
                .ok_or(BtrfsError::InvalidFileExtentRange)?;
            if has_first && checksum.verify(sum, sector) {
                continue;
            }
            self.read_checked(logical + (index * size) as u64, sector, sum)?;
        }
        Ok(())
    }

    /// Reads a sector from the first copy that has the right checksum.
    #[cold]
    #[inline(never)]
    fn read_checked(&self, logical: u64, sector: &mut [u8], sum: &[u8]) -> Result<()> {
        let copies = self.map(logical)?.places().len();
        let mut last = None;
        for copy in 0..copies {
            match self.read_copy(logical, sector, copy) {
                Ok(()) if self.geometry.checksum.verify(sum, sector) => return Ok(()),
                Ok(()) => {
                    last = Some(BtrfsError::InvalidChecksum {
                        structure: "data sector",
                        logical,
                    });
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or(BtrfsError::LogicalAddressUnmapped { logical }))
    }

    /// Reads data without checksums.
    fn read_any_copy(&self, logical: u64, buffer: &mut [u8]) -> Result<()> {
        if buffer.is_empty() {
            return Ok(());
        }
        let copies = self.map(logical)?.places().len();
        let mut result = Ok(());
        for copy in 0..copies {
            result = self.read_copy(logical, buffer, copy);
            if result.is_ok() {
                break;
            }
        }
        result
    }
}
