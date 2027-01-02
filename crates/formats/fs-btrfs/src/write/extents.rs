//! The extents of a file: their items in the tree of the subvolume.

use fsmnt_parser_core::bytes::le_u64;

use super::refs::{Target, User};
use super::space::Extent;
use super::state::{Change, Root, View};
use crate::item::{Compression, EXTENT_DATA_KEY, ExtentKind, FileExtent, malformed};
use crate::{DiskKey, Result};

/// The offsets in an item.
const GENERATION: usize = 0;
const RAM_LENGTH: usize = 8;
pub(super) const KIND: usize = 20;
pub(super) const LOGICAL: usize = 21;
pub(super) const DISK_LENGTH: usize = 29;
pub(super) const OFFSET: usize = 37;
const LENGTH: usize = 45;
/// The size of an item that is not inline.
pub(super) const SIZE: usize = 53;
/// The size of the header before inline data.
pub(super) const INLINE_HEADER: usize = 21;

pub(super) const INLINE: u8 = 0;
const REGULAR: u8 = 1;

/// The largest size of a data extent, as in Linux.
const LARGEST_EXTENT: u64 = 128 << 20;

/// The identity of a file: its subvolume, and its number there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FileId {
    pub(super) tree: u64,
    pub(super) inode: u64,
}

impl FileId {
    pub(super) const fn key(self, item_type: u8, offset: u64) -> DiskKey {
        DiskKey {
            object_id: self.inode,
            item_type,
            offset,
        }
    }
}

/// Where the bytes of a part of a file are.
#[derive(Clone, Copy, Debug)]
pub(super) struct Placed {
    /// The offset in the file.
    pub(super) start: u64,
    /// The whole extent on the devices.
    pub(super) extent: Extent,
    /// The offset in the extent, and the length of the part.
    pub(super) offset: u64,
    pub(super) length: u64,
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn number(bytes: &[u8], offset: usize) -> u64 {
    le_u64(bytes, offset)
}

impl View<'_> {
    /// Returns the last extent of a file that begins before `end`.
    #[inline(never)]
    fn last_extent(self, root: &Root, file: FileId, end: u64) -> Result<Option<FileExtent>> {
        let key = file.key(EXTENT_DATA_KEY, end - 1);
        let found = self.last_to(root, key)?;
        let Some(found) = found.filter(|found| {
            (found.key().object_id, found.key().item_type) == (key.object_id, key.item_type)
        }) else {
            return Ok(None);
        };
        let sector = u32::try_from(self.io.geometry().sector_size).unwrap_or(u32::MAX);
        FileExtent::parse(found.key(), found.data(), sector).map(Some)
    }

    /// Returns the extent that has a byte of a file, or the first one after it.
    #[inline(never)]
    pub(super) fn file_extent(
        self,
        root: &Root,
        inode: u64,
        offset: u64,
    ) -> Result<Option<FileExtent>> {
        let sector_size = self.io.geometry().sector();
        let key = DiskKey {
            object_id: inode,
            item_type: EXTENT_DATA_KEY,
            offset,
        };
        let short_sector = u32::try_from(sector_size).unwrap_or(u32::MAX);
        let parse = |key: DiskKey, data: &[u8]| FileExtent::parse(key, data, short_sector);
        let is_extent = |key: DiskKey| (key.object_id, key.item_type) == (inode, EXTENT_DATA_KEY);
        let Some(found) = self.last_to(root, key)? else {
            return Ok(None);
        };
        if is_extent(found.key()) {
            let extent = parse(found.key(), found.data())?;
            if extent.file_range_end(short_sector)? > offset {
                return Ok(Some(extent));
            }
        }
        match self.after(root, found)? {
            Some(found) if is_extent(found.key()) => Ok(Some(parse(found.key(), found.data())?)),
            _ => Ok(None),
        }
    }
}

/// The user of an extent for an extent item of a file.
pub(super) fn user_of(file: FileId, start: u64, offset: u64) -> User {
    User::Data {
        root: file.tree,
        inode: file.inode,
        offset: start.wrapping_sub(offset),
    }
}

const fn target_of(extent: Extent) -> Target {
    Target {
        logical: extent.logical,
        length: extent.length,
        level: None,
    }
}

impl Change<'_> {
    /// Removes the extents from `start` to `end`, and cuts the ones at the ends. At most
    /// `limit` extents go, and the last ones of the file first.
    ///
    /// Returns the bytes that the file had there, and the start of the part that is free
    /// now. That is `start`, or else more extents are there.
    #[inline(never)]
    pub(super) fn drop_extents(
        &mut self,
        file: FileId,
        start: u64,
        end: u64,
        limit: usize,
    ) -> Result<(u64, u64)> {
        let index = self.root_index(file.tree)?;
        let short_sector = u32::try_from(self.geometry().sector_size).unwrap_or(u32::MAX);
        let (mut bytes, mut free, mut count) = (0, end, 0);
        while free > start {
            let root = &self.state.roots[index];
            let Some(extent) = self.view().last_extent(root, file, free)? else {
                break;
            };
            let extent_end = extent.file_range_end(short_sector)?;
            if extent_end <= start {
                break;
            }
            if count == limit {
                return Ok((bytes, free));
            }
            count += 1;
            let first = extent.file_offset.max(start);
            // An inline extent goes completely: its sector is the only one of the file.
            if first == extent.file_offset && extent_end <= end {
                self.drop_whole(file, &extent)?;
            } else {
                self.drop_part(file, &extent, first, extent_end.min(end))?;
            }
            if extent.kind == ExtentKind::Inline {
                bytes += extent.ram_bytes;
            } else if extent.disk_logical != 0 {
                bytes += extent_end.min(end) - first;
            }
            free = first;
        }
        Ok((bytes, start))
    }

    /// Removes the bytes from `start` to `end` from an extent, which has all of them and
    /// others.
    #[inline(never)]
    fn drop_part(&mut self, file: FileId, extent: &FileExtent, start: u64, end: u64) -> Result<()> {
        let key = file.key(EXTENT_DATA_KEY, extent.file_offset);
        if extent.kind == ExtentKind::Inline {
            return Err(malformed(key));
        }
        let extent_end = extent.file_offset + extent.logical_bytes;
        let (has_before, has_after) = (start > extent.file_offset, end < extent_end);
        let on_disk = Extent {
            logical: extent.disk_logical,
            length: extent.disk_bytes,
        };
        let user = user_of(file, extent.file_offset, extent.extent_offset);
        let has_data = on_disk.logical != 0;
        if has_after {
            let skipped = end - extent.file_offset;
            let (offset, length) = (extent.extent_offset + skipped, extent_end - end);
            let set = |bytes: &mut [u8]| {
                // A hole has no place.
                put(bytes, OFFSET, if has_data { offset } else { 0 });
                put(bytes, LENGTH, length);
                if !has_data {
                    put(bytes, RAM_LENGTH, length);
                }
            };
            let new_key = file.key(EXTENT_DATA_KEY, end);
            if has_before {
                let item = self.item(file.tree, key)?.ok_or_else(|| malformed(key))?;
                self.insert(file.tree, new_key, SIZE, |bytes| {
                    bytes.copy_from_slice(&item);
                    set(bytes);
                })?;
                if has_data {
                    // Both parts have the same user.
                    self.add_user(target_of(on_disk), user)?;
                }
            } else {
                self.edit(file.tree, key, set)?;
                return self.change_key(file.tree, key, new_key);
            }
        }
        let length = start - extent.file_offset;
        self.edit(file.tree, key, |bytes| {
            put(bytes, LENGTH, length);
            if !has_data {
                put(bytes, RAM_LENGTH, length);
            }
        })
    }

    /// Removes an extent from a file.
    #[inline(never)]
    fn drop_whole(&mut self, file: FileId, extent: &FileExtent) -> Result<()> {
        self.remove(file.tree, file.key(EXTENT_DATA_KEY, extent.file_offset))?;
        if extent.kind == ExtentKind::Inline || extent.disk_logical == 0 {
            return Ok(());
        }
        let on_disk = Extent {
            logical: extent.disk_logical,
            length: extent.disk_bytes,
        };
        let user = user_of(file, extent.file_offset, extent.extent_offset);
        if self.drop_user(target_of(on_disk), user)? {
            self.state.space.dropped.try_reserve(1)?;
            self.state.space.dropped.push(on_disk);
        }
        Ok(())
    }

    /// Ends the extents of this transaction that lost their last user.
    pub(super) fn end_dropped(&mut self, first: usize) -> Result<()> {
        let mut index = first;
        while let Some(&extent) = self.state.space.dropped.get(index) {
            let is_unused = self
                .state
                .references
                .find(extent.logical)
                .is_some_and(|head| head.is_new && head.delta == 0);
            if is_unused {
                // The space can get other data in this transaction.
                self.forget_extent(extent.logical)?;
                self.remove_checksums(extent)?;
                index += 1;
            } else {
                // It got another user in the same change.
                self.state.space.dropped.swap_remove(index);
            }
        }
        Ok(())
    }

    /// Gives a part of an extent to a file. Nothing is there in the file. The extent is
    /// new, or the file had it already.
    #[inline(never)]
    pub(super) fn add_file_extent(
        &mut self,
        file: FileId,
        placed: &Placed,
        is_new: bool,
    ) -> Result<()> {
        if is_new {
            if self.extend_last(file, placed)? {
                return Ok(());
            }
            self.add_extent(target_of(placed.extent))?;
        }
        let user = user_of(file, placed.start, placed.offset);
        self.add_user(target_of(placed.extent), user)?;
        self.insert_extent_item(file, placed)
    }

    #[inline(never)]
    fn insert_extent_item(&mut self, file: FileId, placed: &Placed) -> Result<()> {
        let generation = self.state.generation;
        let key = file.key(EXTENT_DATA_KEY, placed.start);
        self.insert(file.tree, key, SIZE, |bytes| {
            put(bytes, GENERATION, generation);
            let is_hole = placed.extent.logical == 0;
            let ram = if is_hole {
                placed.length
            } else {
                placed.extent.length
            };
            put(bytes, RAM_LENGTH, ram);
            bytes[KIND] = REGULAR;
            put(bytes, LOGICAL, placed.extent.logical);
            put(bytes, DISK_LENGTH, placed.extent.length);
            put(bytes, OFFSET, placed.offset);
            put(bytes, LENGTH, placed.length);
        })
    }

    /// Adds a hole, which a volume without the feature `no_holes` needs.
    pub(super) fn add_hole(&mut self, file: FileId, start: u64, end: u64) -> Result<()> {
        if start >= end || self.geometry().no_holes {
            return Ok(());
        }
        let extent = Extent {
            logical: 0,
            length: 0,
        };
        let placed = Placed {
            start,
            extent,
            offset: 0,
            length: end - start,
        };
        self.insert_extent_item(file, &placed)
    }

    /// Makes the extent before a new one longer, if both are next to each other and the
    /// extent tree does not have the first one yet.
    #[inline(never)]
    fn extend_last(&mut self, file: FileId, placed: &Placed) -> Result<bool> {
        let index = self.root_index(file.tree)?;
        let root = self.state.roots[index];
        let Some(last) = placed.start.checked_sub(1) else {
            return Ok(false);
        };
        let Some(found) = self
            .view()
            .last_to(&root, file.key(EXTENT_DATA_KEY, last))?
        else {
            return Ok(false);
        };
        let (key, data) = (found.key(), found.data());
        if (key.object_id, key.item_type) != (file.inode, EXTENT_DATA_KEY)
            || data.len() != SIZE
            || data[KIND] != REGULAR
            // The compression and the encryption.
            || data[KIND - 4..KIND] != [0; 4]
        {
            return Ok(false);
        }
        let old = Extent {
            logical: number(data, LOGICAL),
            length: number(data, DISK_LENGTH),
        };
        let length = old.length + placed.length;
        let is_whole = number(data, OFFSET) == 0 && number(data, LENGTH) == old.length;
        drop(found);
        if old.logical == 0
            || !is_whole
            || old.end() != placed.extent.logical
            || key.offset + old.length != placed.start
            || length > LARGEST_EXTENT
            || self.state.space.group_index(old.logical)?
                != self.state.space.group_index(placed.extent.logical)?
            || !self.extend_new_extent(old.logical, length)?
        {
            return Ok(false);
        }
        self.edit(file.tree, key, |bytes| {
            put(bytes, RAM_LENGTH, length);
            put(bytes, DISK_LENGTH, length);
            put(bytes, LENGTH, length);
        })?;
        Ok(true)
    }

    /// Adds inline data as the only extent of a file.
    pub(super) fn add_inline(&mut self, file: FileId, data: &[u8]) -> Result<()> {
        let generation = self.state.generation;
        let key = file.key(EXTENT_DATA_KEY, 0);
        self.insert(file.tree, key, INLINE_HEADER + data.len(), |bytes| {
            put(bytes, GENERATION, generation);
            put(bytes, RAM_LENGTH, data.len() as u64);
            bytes[KIND] = INLINE;
            bytes[INLINE_HEADER..].copy_from_slice(data);
        })
    }
}

/// Whether the bytes of an extent are on the devices as they are.
pub(super) fn is_plain(extent: &FileExtent) -> bool {
    extent.compression == Compression::None
        && extent.kind == ExtentKind::Regular
        && extent.disk_logical != 0
}
