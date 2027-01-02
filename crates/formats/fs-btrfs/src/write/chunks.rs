//! New chunks, for a volume whose chunks are full.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u64;
use fsmnt_parser_core::memory::{sort_by_key, try_push, try_zeroed};
use zerocopy::IntoBytes;

use super::device::{Chunk, STRIPE, Stripe};
use super::extent::EXTENT_TREE;
use super::layout;
use super::space::{Extent, FreeMap, Group, visit_reserved};
use super::state::{Change, Undo};
use crate::chunk::{CHUNK_ITEM_KEY, content, profile};
use crate::item::{CHUNK_TREE_OBJECT_ID, malformed};
use crate::{BtrfsError, DiskKey, Result};

pub(super) const DEVICE_TREE: u64 = 4;
pub(super) const BLOCK_GROUP_TREE: u64 = 11;

/// The object of all chunks.
const CHUNK_OBJECT: u64 = 256;
const DEVICE_ITEMS: u64 = 1;
const DEVICE_EXTENT: u8 = 204;
const DEVICE_ITEM: u8 = 216;
pub(super) const GROUP_ITEM: u8 = 192;
pub(super) const GROUP_SIZE: usize = 24;
const DEVICE_EXTENT_SIZE: usize = 48;
const CHUNK_HEADER: usize = 48;
const CHUNK_STRIPE: usize = 32;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// Linux uses no chunk in the first MiB of a device. A stripe is a multiple of it here.
const UNIT: u64 = MIB;

/// Free space of a device.
#[derive(Clone, Copy)]
struct Hole {
    device: usize,
    start: u64,
    length: u64,
}

fn put(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// The number of copies of a profile, and whether each copy has several stripes.
fn shape(flags: u64) -> (usize, bool) {
    match flags & profile::MASK {
        profile::RAID0 => (1, true),
        profile::RAID1 | profile::DUP => (2, false),
        profile::RAID10 => (2, true),
        profile::RAID1C3 => (3, false),
        profile::RAID1C4 => (4, false),
        _ => (1, false),
    }
}

impl Change<'_> {
    /// The profile for a new chunk: the one with the most copies that the volume has for
    /// this content.
    fn new_profile(&self, kind: u64) -> u64 {
        const ORDER: [u64; 6] = [
            profile::RAID1C4,
            profile::RAID1C3,
            profile::RAID10,
            profile::RAID1,
            profile::DUP,
            profile::RAID0,
        ];
        let has = |flag: u64| {
            self.state
                .space
                .groups
                .iter()
                .any(|group| group.flags & kind != 0 && group.flags & flag != 0)
        };
        ORDER.into_iter().find(|&flag| has(flag)).unwrap_or(0)
    }

    /// Returns the largest hole of each device, the largest one first.
    fn holes(&self) -> Result<Vec<Hole>> {
        let mut holes = Vec::new();
        let mut index = 0;
        while let Some((id, _)) = self.io.device(index) {
            let length = self
                .state
                .superblock
                .device(index)
                .map_or(0, |device| device.total_bytes.get());
            let mut best = Hole {
                device: index,
                start: 0,
                length: 0,
            };
            self.for_each_hole(id, length, |start, length| {
                if length > best.length {
                    (best.start, best.length) = (start, length);
                }
            })?;
            try_push(&mut holes, best)?;
            index += 1;
        }
        sort_by_key(&mut holes, |hole| (u64::MAX - hole.length, hole.device));
        Ok(holes)
    }

    #[inline(never)]
    fn for_each_hole(&self, id: u64, length: u64, mut visit: impl FnMut(u64, u64)) -> Result<()> {
        let root = self.view().main_root(DEVICE_TREE)?;
        let mut free = UNIT;
        let mut found = self
            .view()
            .first_from(root, DiskKey::range_start(id, DEVICE_EXTENT))?;
        while let Some(item) = found {
            let key = item.key();
            if (key.object_id, key.item_type) != (id, DEVICE_EXTENT) {
                break;
            }
            if item.data().len() != DEVICE_EXTENT_SIZE {
                return Err(malformed(key));
            }
            if key.offset > free {
                visit(free, key.offset - free);
            }
            let end = key.offset.checked_add(le_u64(item.data(), 24));
            free = free.max(end.ok_or_else(|| malformed(key))?.next_multiple_of(UNIT));
            found = self.view().after(root, item)?;
        }
        if length > free {
            visit(free, length - free);
        }
        Ok(())
    }

    /// Chooses the stripes of a new chunk.
    fn plan_chunk(&self, kind: u64) -> Result<Chunk> {
        let content = if self.geometry().mixed_groups && kind != content::SYSTEM {
            content::DATA | content::METADATA
        } else {
            kind
        };
        let flags = content | self.new_profile(kind);
        let (copies, is_striped) = shape(flags);
        let is_dup = flags & profile::DUP != 0;
        let mut holes = self.holes()?;
        let total = self.total_bytes();
        let (stripe, chunk) = if content & content::DATA != 0 {
            (GIB, 10 * GIB)
        } else if content == content::SYSTEM {
            (8 * MIB, 64 * MIB)
        } else if total > 50 * GIB {
            (GIB, GIB)
        } else {
            (256 * MIB, 256 * MIB)
        };
        let per_hole = if is_dup { 2 } else { 1 };
        holes.retain(|hole| hole.length / per_hole >= UNIT);
        let wanted = if is_dup { 1 } else { copies };
        let count = if is_striped {
            // The sub stripes of Linux have at most the number of stripes in a leaf.
            (holes.len() / copies * copies).min(32)
        } else {
            wanted
        };
        if count < wanted || holes.len() < count || count == 0 {
            return Err(BtrfsError::DiskFull);
        }
        holes.truncate(count);
        let width = if is_striped { count / copies } else { 1 } as u64;
        let smallest = holes.last().map_or(0, |hole| hole.length / per_hole);
        // A tenth of the volume at most, as in Linux, so that the last chunks stay
        // possible for each content.
        let largest = chunk.min(total / 10) / width;
        let length = smallest.min(stripe).min(largest).max(UNIT) / UNIT * UNIT;
        let mut stripes = Vec::new();
        for hole in &holes {
            for copy in 0..per_hole {
                let stripe = Stripe {
                    device: hole.device,
                    offset: hole.start + copy * length,
                };
                try_push(&mut stripes, stripe)?;
            }
        }
        let logical = self.state.space.groups.last().map_or(0, Group::end);
        Ok(Chunk {
            logical: logical.next_multiple_of(UNIT),
            length: length * width,
            flags,
            stripes,
        })
    }

    fn total_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        let mut index = 0;
        while let Some(device) = self.state.superblock.device(index) {
            total = total.saturating_add(device.total_bytes.get());
            index += 1;
        }
        total
    }

    /// Makes a chunk and its group.
    #[inline(never)]
    pub(super) fn add_chunk(&mut self, kind: u64) -> Result<()> {
        let chunk = self.plan_chunk(kind)?;
        let (logical, length, flags) = (chunk.logical, chunk.length, chunk.flags);
        let stripe_length = chunk.stripe_length();
        let item = self.chunk_item(&chunk)?;
        let mut stripes = Vec::new();
        stripes.try_reserve_exact(chunk.stripes.len())?;
        stripes.extend_from_slice(&chunk.stripes);

        // The items of the chunk can go into the chunk itself.
        self.add_empty_group(chunk)?;
        let index = self.state.space.groups.len() - 1;
        let key = DiskKey {
            object_id: CHUNK_OBJECT,
            item_type: CHUNK_ITEM_KEY,
            offset: logical,
        };
        self.insert(CHUNK_TREE_OBJECT_ID, key, item.len(), |bytes| {
            bytes.copy_from_slice(&item);
        })?;
        if flags & content::SYSTEM != 0 {
            let mut entry = try_zeroed(layout::key_bytes(key).len() + item.len())?;
            let (start, rest) = entry.split_at_mut(layout::key_bytes(key).len());
            start.copy_from_slice(&layout::key_bytes(key));
            rest.copy_from_slice(&item);
            self.state.superblock.add_system_chunk(&entry)?;
        }
        for stripe in &stripes {
            self.add_device_extent(stripe, stripe_length, logical)?;
        }
        let extent = Extent { logical, length };
        if self.view().has_free_space_tree() {
            let info = self.add_free_group(extent)?;
            self.state.space.groups[index].tree = Some(info);
        }
        let key = DiskKey {
            object_id: logical,
            item_type: GROUP_ITEM,
            offset: length,
        };
        self.insert(self.group_tree(), key, GROUP_SIZE, |bytes| {
            put(bytes, 8, CHUNK_OBJECT);
            put(bytes, 16, flags);
        })
    }

    /// Makes the space of a chunk usable.
    #[inline(never)]
    fn add_empty_group(&mut self, chunk: Chunk) -> Result<()> {
        let mut group = Group::new(self.geometry(), &chunk);
        let mut map = FreeMap::new(group.bits()?)?;
        map.set(0, group.bits()?);
        visit_reserved(&chunk, &mut |extent| {
            let (first, count) = group.bits_of(extent);
            map.clear(first, count);
        });
        group.set_map(map);
        group.is_dirty = true;
        let superblock = self.state.superblock.try_clone()?;
        self.io.add_chunk(chunk)?;
        if let Err(error) = self.note(Undo::Chunk { superblock }) {
            self.io.remove_last_chunk();
            return Err(error);
        }
        self.state.space.groups.try_reserve(1)?;
        self.note(Undo::NewGroup)?;
        self.state.space.push(group);
        Ok(())
    }

    /// The bytes of a chunk item.
    fn chunk_item(&self, chunk: &Chunk) -> Result<Vec<u8>> {
        let mut item = try_zeroed(CHUNK_HEADER + chunk.stripes.len() * CHUNK_STRIPE)?;
        put(&mut item, 0, chunk.length);
        put(&mut item, 8, EXTENT_TREE);
        put(&mut item, 16, STRIPE);
        put(&mut item, 24, chunk.flags);
        let stripe = u32::try_from(STRIPE).map_err(|_| BtrfsError::IntegerOverflow)?;
        let sector =
            u32::try_from(self.geometry().sector_size).map_err(|_| BtrfsError::IntegerOverflow)?;
        item[32..36].copy_from_slice(&stripe.to_le_bytes());
        item[36..40].copy_from_slice(&stripe.to_le_bytes());
        item[40..44].copy_from_slice(&sector.to_le_bytes());
        let count = u16::try_from(chunk.stripes.len()).map_err(|_| BtrfsError::IntegerOverflow)?;
        item[44..46].copy_from_slice(&count.to_le_bytes());
        item[46] = if chunk.flags & profile::RAID10 != 0 {
            2
        } else {
            1
        };
        for (stripe, bytes) in chunk
            .stripes
            .iter()
            .zip(item[CHUNK_HEADER..].chunks_exact_mut(CHUNK_STRIPE))
        {
            let (id, uuid) = self.io.device(stripe.device).ok_or(BtrfsError::NoDevices)?;
            put(bytes, 0, id);
            put(bytes, 8, stripe.offset);
            bytes[16..].copy_from_slice(&uuid);
        }
        Ok(item)
    }

    /// Gives a part of a device to a chunk.
    fn add_device_extent(&mut self, stripe: &Stripe, length: u64, chunk: u64) -> Result<()> {
        let (id, _) = self.io.device(stripe.device).ok_or(BtrfsError::NoDevices)?;
        let uuid = self.geometry().chunk_tree_uuid;
        let key = DiskKey {
            object_id: id,
            item_type: DEVICE_EXTENT,
            offset: stripe.offset,
        };
        self.insert(DEVICE_TREE, key, DEVICE_EXTENT_SIZE, |bytes| {
            put(bytes, 0, CHUNK_TREE_OBJECT_ID);
            put(bytes, 8, CHUNK_OBJECT);
            put(bytes, 16, chunk);
            put(bytes, 24, length);
            bytes[32..].copy_from_slice(&uuid);
        })?;
        let item = self
            .state
            .superblock
            .use_device(stripe.device, length)
            .copied()
            .ok_or(BtrfsError::NoDevices)?;
        let key = DiskKey {
            object_id: DEVICE_ITEMS,
            item_type: DEVICE_ITEM,
            offset: id,
        };
        let is_valid = self.edit(CHUNK_TREE_OBJECT_ID, key, |bytes| {
            let is_valid = bytes.len() == item.as_bytes().len();
            if is_valid {
                bytes[16..24].copy_from_slice(&item.as_bytes()[16..24]);
            }
            is_valid
        })?;
        if is_valid {
            Ok(())
        } else {
            Err(malformed(key))
        }
    }

    /// The tree with the items of the groups.
    pub(super) fn group_tree(&self) -> u64 {
        if self.state.superblock.has_block_group_tree {
            BLOCK_GROUP_TREE
        } else {
            EXTENT_TREE
        }
    }

    /// Writes the items of the changed groups. Returns whether there was one.
    #[inline(never)]
    pub(super) fn write_groups(&mut self) -> Result<bool> {
        let tree = self.group_tree();
        let mut found = false;
        for index in 0..self.state.space.groups.len() {
            let group = &self.state.space.groups[index];
            if !group.is_dirty {
                continue;
            }
            found = true;
            let used = group.used;
            let key = DiskKey {
                object_id: group.logical,
                item_type: GROUP_ITEM,
                offset: group.length,
            };
            self.change_group(index, |group| group.is_dirty = false)?;
            self.edit(tree, key, |bytes| put(bytes, 0, used))?;
        }
        Ok(found)
    }
}
