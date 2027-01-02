//! The free-space tree, which lists the space between the extents of each group.
//!
//! A group has either an item for each free extent, or bitmaps. The writer keeps the
//! kind that the group has.

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{sort_by_key, try_push};

use super::extent::EXTENT_TREE;
use super::space::{Extent, FreeMap, FreeSpaceInfo, Group};
use super::state::{Change, View};
use crate::item::malformed;
use crate::{BtrfsError, DiskKey, Result};

pub(super) const FREE_SPACE_TREE: u64 = 10;

const INFO: u8 = 198;
const EXTENT: u8 = 199;
const BITMAP: u8 = 200;
const EXTENT_ITEM: u8 = 168;
const METADATA_ITEM: u8 = 169;
const INFO_SIZE: usize = 8;
const USES_BITMAPS: u32 = 1;

/// A change for the free-space tree.
#[derive(Clone, Copy, Debug)]
pub(super) struct SpaceChange {
    extent: Extent,
    is_free: bool,
}

const fn extent_key(extent: Extent) -> DiskKey {
    DiskKey {
        object_id: extent.logical,
        item_type: EXTENT,
        offset: extent.length,
    }
}

impl View<'_> {
    pub(super) const fn has_free_space_tree(self) -> bool {
        self.state.superblock.has_free_space_tree
    }

    /// Sets the bits of the free sectors of a group.
    pub(super) fn read_free_space(self, group: &Group, map: &mut FreeMap) -> Result<()> {
        if !self.has_free_space_tree() {
            return self.read_extents(group, map);
        }
        let root = self.main_root(FREE_SPACE_TREE)?;
        let mut found = self.first_from(root, DiskKey::range_start(group.logical, 0))?;
        while let Some(item) = found {
            let key = item.key();
            if key.object_id >= group.end() {
                break;
            }
            let extent = Extent {
                logical: key.object_id,
                length: key.offset,
            };
            if key.offset == 0 || key.offset > group.end() - key.object_id {
                return Err(malformed(key));
            }
            let (first, count) = group.bits_of(extent);
            match key.item_type {
                INFO => {}
                EXTENT => map.set(first, count),
                BITMAP if item.data().len() == count.div_ceil(8) => {
                    for (index, byte) in item.data().iter().enumerate() {
                        for bit in (0..8).filter(|bit| byte >> bit & 1 != 0) {
                            if index * 8 + bit < count {
                                map.set(first + index * 8 + bit, 1);
                            }
                        }
                    }
                }
                _ => return Err(malformed(key)),
            }
            found = self.after(root, item)?;
        }
        Ok(())
    }

    /// Finds the free sectors between the extents of the extent tree.
    fn read_extents(self, group: &Group, map: &mut FreeMap) -> Result<()> {
        map.set(0, group.bits()?);
        let root = self.main_root(EXTENT_TREE)?;
        let mut found = self.first_from(root, DiskKey::range_start(group.logical, 0))?;
        while let Some(item) = found {
            let key = item.key();
            if key.object_id >= group.end() {
                break;
            }
            let length = match key.item_type {
                EXTENT_ITEM => key.offset,
                METADATA_ITEM => self.io.geometry().node(),
                _ => 0,
            };
            if length > group.end() - key.object_id {
                return Err(malformed(key));
            }
            let (first, count) = group.bits_of(Extent {
                logical: key.object_id,
                length,
            });
            map.clear(first, count);
            found = self.after(root, item)?;
        }
        Ok(())
    }

    /// Returns the free extent that has `logical`.
    fn free_extent_at(self, logical: u64) -> Result<Option<Extent>> {
        let root = self.main_root(FREE_SPACE_TREE)?;
        let found = self.last_to(root, DiskKey::range_end(logical, EXTENT))?;
        Ok(found
            .map(|found| found.key())
            .filter(|key| key.item_type == EXTENT && logical - key.object_id < key.offset)
            .map(|key| Extent {
                logical: key.object_id,
                length: key.offset,
            }))
    }

    /// Finds the bitmap for a sector: its key, and the index of the bit.
    fn bitmap_at(self, logical: u64) -> Result<(DiskKey, usize)> {
        let root = self.main_root(FREE_SPACE_TREE)?;
        let missing = DiskKey {
            object_id: logical,
            item_type: BITMAP,
            offset: 0,
        };
        let found = self
            .last_to(root, DiskKey::range_end(logical, BITMAP))?
            .ok_or_else(|| malformed(missing))?;
        let key = found.key();
        if key.item_type != BITMAP || logical - key.object_id >= key.offset {
            return Err(malformed(missing));
        }
        let index = (logical - key.object_id) / self.io.geometry().sector();
        let index = usize::try_from(index).map_err(|_| BtrfsError::IntegerOverflow)?;
        if index / 8 >= found.data().len() {
            return Err(malformed(key));
        }
        Ok((key, index))
    }

    fn is_free_in_bitmap(self, logical: u64) -> Result<bool> {
        let (key, index) = self.bitmap_at(logical)?;
        let root = self.main_root(FREE_SPACE_TREE)?;
        let found = self.get(root, key)?;
        Ok(found.is_some_and(|found| found.data()[index / 8] >> (index % 8) & 1 != 0))
    }
}

impl Change<'_> {
    pub(super) fn note_free_space(&mut self, extent: Extent, is_free: bool) -> Result<()> {
        if self.view().has_free_space_tree() {
            let change = SpaceChange { extent, is_free };
            try_push(&mut self.state.space.changes, change)?;
        }
        Ok(())
    }

    /// Brings the noted changes to the free-space tree. Returns whether there was one.
    #[inline(never)]
    pub(super) fn write_free_space(&mut self) -> Result<bool> {
        let mut changes = core::mem::take(&mut self.state.space.changes);
        if changes.is_empty() {
            return Ok(false);
        }
        sort_by_key(&mut changes, |change| change.extent.logical);
        let mut next = 0;
        while let Some(&first) = changes.get(next) {
            next += 1;
            // Extents next to each other need only one change, if they are in one group.
            let index = self.state.space.group_index(first.extent.logical)?;
            let end = self.state.space.groups[index].end();
            let mut extent = first.extent;
            while let Some(other) = changes.get(next)
                && other.is_free == first.is_free
                && other.extent.logical == extent.end()
                && other.extent.logical < end
            {
                extent.length += other.extent.length;
                next += 1;
            }
            self.change_free_space(index, extent, first.is_free)?;
        }
        Ok(true)
    }

    #[inline(never)]
    fn change_free_space(&mut self, index: usize, extent: Extent, is_free: bool) -> Result<()> {
        let group = &self.state.space.groups[index];
        let key = DiskKey {
            object_id: group.logical,
            item_type: INFO,
            offset: group.length,
        };
        let bounds = Extent {
            logical: group.logical,
            length: group.length,
        };
        let info = if let Some(info) = group.tree {
            info
        } else {
            let root = self.view().main_root(FREE_SPACE_TREE)?;
            let found = self.view().get(root, key)?;
            let found = found.filter(|found| found.data().len() == INFO_SIZE);
            let found = found.ok_or_else(|| malformed(key))?;
            let info = FreeSpaceInfo {
                extents: le_u32(found.data(), 0),
                uses_bitmaps: le_u32(found.data(), 4) & USES_BITMAPS != 0,
            };
            self.state.space.groups[index].tree = Some(info);
            info
        };
        let change = match (info.uses_bitmaps, is_free) {
            (true, _) => self.change_bitmaps(bounds, extent, is_free)?,
            (false, true) => self.add_free_extent(bounds, extent)?,
            (false, false) => self.remove_free_extent(extent)?,
        };
        if change != 0 {
            let extents = info
                .extents
                .checked_add_signed(change)
                .ok_or_else(|| malformed(key))?;
            self.change_group(index, |group| {
                if let Some(tree) = &mut group.tree {
                    tree.extents = extents;
                }
            })?;
            self.edit(FREE_SPACE_TREE, key, |bytes| {
                bytes[..4].copy_from_slice(&extents.to_le_bytes());
            })?;
        }
        Ok(())
    }

    /// Returns the change of the number of extents.
    fn add_free_extent(&mut self, group: Extent, extent: Extent) -> Result<i32> {
        let before = match extent.logical.checked_sub(1) {
            Some(last) if last >= group.logical => self.view().free_extent_at(last)?,
            _ => None,
        };
        let after = if extent.end() < group.end() {
            self.view().free_extent_at(extent.end())?
        } else {
            None
        };
        if self.view().free_extent_at(extent.logical)?.is_some() {
            return Err(malformed(extent_key(extent)));
        }
        let mut whole = extent;
        if let Some(after) = after {
            whole.length += after.length;
            self.remove(FREE_SPACE_TREE, extent_key(after))?;
        }
        if let Some(before) = before {
            whole.logical = before.logical;
            whole.length += before.length;
            self.change_key(FREE_SPACE_TREE, extent_key(before), extent_key(whole))?;
        } else {
            self.insert(FREE_SPACE_TREE, extent_key(whole), 0, |_| {})?;
        }
        Ok(1 - i32::from(before.is_some()) - i32::from(after.is_some()))
    }

    /// Returns the change of the number of extents.
    fn remove_free_extent(&mut self, extent: Extent) -> Result<i32> {
        let old = self
            .view()
            .free_extent_at(extent.logical)?
            .filter(|old| extent.end() <= old.end())
            .ok_or_else(|| malformed(extent_key(extent)))?;
        let before = Extent {
            logical: old.logical,
            length: extent.logical - old.logical,
        };
        let after = Extent {
            logical: extent.end(),
            length: old.end() - extent.end(),
        };
        match (before.length > 0, after.length > 0) {
            (false, false) => {
                self.remove(FREE_SPACE_TREE, extent_key(old))?;
                Ok(-1)
            }
            (true, false) => {
                self.change_key(FREE_SPACE_TREE, extent_key(old), extent_key(before))?;
                Ok(0)
            }
            (false, true) => {
                self.change_key(FREE_SPACE_TREE, extent_key(old), extent_key(after))?;
                Ok(0)
            }
            (true, true) => {
                self.change_key(FREE_SPACE_TREE, extent_key(old), extent_key(before))?;
                self.insert(FREE_SPACE_TREE, extent_key(after), 0, |_| {})?;
                Ok(1)
            }
        }
    }

    /// Returns the change of the number of extents.
    fn change_bitmaps(&mut self, group: Extent, extent: Extent, is_free: bool) -> Result<i32> {
        let sector = self.geometry().sector();
        let has_before = extent.logical > group.logical
            && self.view().is_free_in_bitmap(extent.logical - sector)?;
        let has_after =
            extent.end() < group.end() && self.view().is_free_in_bitmap(extent.end())?;
        let mut logical = extent.logical;
        while logical < extent.end() {
            let (key, first) = self.view().bitmap_at(logical)?;
            let end = extent.end().min(key.object_id + key.offset);
            let count = usize::try_from((end - logical) / sector)
                .map_err(|_| BtrfsError::IntegerOverflow)?;
            let is_valid = self.edit(FREE_SPACE_TREE, key, |bytes| {
                (first..first + count).all(|bit| {
                    let Some(byte) = bytes.get_mut(bit / 8) else {
                        return false;
                    };
                    let mask = 1 << (bit % 8);
                    let was_free = *byte & mask != 0;
                    *byte ^= mask;
                    was_free != is_free
                })
            })?;
            if !is_valid {
                return Err(malformed(key));
            }
            logical = end;
        }
        let change = 1 - i32::from(has_before) - i32::from(has_after);
        Ok(if is_free { change } else { -change })
    }

    /// Adds the items of a new group, which is all free.
    pub(super) fn add_free_group(&mut self, group: Extent) -> Result<FreeSpaceInfo> {
        let key = DiskKey {
            object_id: group.logical,
            item_type: INFO,
            offset: group.length,
        };
        self.insert(FREE_SPACE_TREE, key, INFO_SIZE, |bytes| bytes[0] = 1)?;
        self.insert(FREE_SPACE_TREE, extent_key(group), 0, |_| {})?;
        Ok(FreeSpaceInfo {
            extents: 1,
            uses_bitmaps: false,
        })
    }
}
