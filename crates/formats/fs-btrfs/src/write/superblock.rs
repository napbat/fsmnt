//! The superblocks that end a transaction.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};
use zerocopy::{FromBytes, IntoBytes, U32, U64};

use super::device::{Device, Volume};
use super::state::Root;
use crate::io::{ReadAt, WriteAt};
use crate::superblock::{RawDeviceItem, RawSuperblock, SYSTEM_CHUNK_ARRAY_CAPACITY};
use crate::{BtrfsError, Result, SUPERBLOCK_MIRROR_OFFSETS, SUPERBLOCK_SIZE};

/// The number of old roots that a superblock keeps.
const BACKUPS: usize = 4;
/// The flag for a superblock that is on the disk.
const WRITTEN: u64 = 1;

/// The values of the superblocks that a transaction can change.
pub(super) struct Superblock {
    /// The superblock of one device. The others differ only in the part for the device.
    bytes: Vec<u8>,
    /// The part for each device.
    devices: Vec<RawDeviceItem>,
    pub(super) has_free_space_tree: bool,
    pub(super) has_block_group_tree: bool,
}

/// The roots that a superblock names.
pub(super) struct Roots {
    pub(super) root: Root,
    pub(super) chunk: Root,
    pub(super) extent: Root,
    pub(super) files: Root,
    pub(super) device: Root,
    pub(super) checksum: Root,
}

fn raw(bytes: &[u8]) -> Result<&RawSuperblock> {
    RawSuperblock::ref_from_bytes(bytes).map_err(|_| BtrfsError::IntegerOverflow)
}

fn raw_mut(bytes: &mut [u8]) -> Result<&mut RawSuperblock> {
    RawSuperblock::mut_from_bytes(bytes).map_err(|_| BtrfsError::IntegerOverflow)
}

impl Superblock {
    /// Takes the superblocks of all devices, in their order.
    pub(super) fn new(
        mut copies: Vec<Vec<u8>>,
        has_free_space_tree: bool,
        has_block_group_tree: bool,
    ) -> Result<Self> {
        let mut devices = Vec::new();
        for bytes in &copies {
            try_push(&mut devices, raw(bytes)?.device)?;
        }
        if copies.is_empty() {
            return Err(BtrfsError::NoDevices);
        }
        Ok(Self {
            bytes: copies.swap_remove(0),
            devices,
            has_free_space_tree,
            has_block_group_tree,
        })
    }

    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            bytes: try_to_vec(&self.bytes)?,
            devices: try_to_vec(&self.devices)?,
            ..*self
        })
    }

    pub(super) fn device(&self, index: usize) -> Option<&RawDeviceItem> {
        self.devices.get(index)
    }

    /// Notes that a device has `length` more bytes in chunks. Returns the new item.
    pub(super) fn use_device(&mut self, index: usize, length: u64) -> Option<&RawDeviceItem> {
        let device = self.devices.get_mut(index)?;
        device.bytes_used = U64::new(device.bytes_used.get().saturating_add(length));
        Some(device)
    }

    /// Adds a chunk to the list that a system needs to read the chunk tree.
    pub(super) fn add_system_chunk(&mut self, item: &[u8]) -> Result<()> {
        let raw = raw_mut(&mut self.bytes)?;
        let old = raw.system_chunk_array_size.get() as usize;
        let end = old + item.len();
        if end > SYSTEM_CHUNK_ARRAY_CAPACITY {
            return Err(BtrfsError::DiskFull);
        }
        raw.system_chunk_array[old..end].copy_from_slice(item);
        raw.system_chunk_array_size =
            U32::new(u32::try_from(end).map_err(|_| BtrfsError::IntegerOverflow)?);
        Ok(())
    }

    /// Returns the superblock for the end of a transaction. It is the base of the next
    /// one.
    pub(super) fn seal(&self, generation: u64, used: u64, roots: &Roots) -> Result<Vec<u8>> {
        let mut bytes = try_to_vec(&self.bytes)?;
        let raw = raw_mut(&mut bytes)?;
        let old = raw.generation.get();
        if raw.uuid_tree_generation.get() == old {
            // This transaction did not change the tree of the UUIDs, so it stays valid.
            raw.uuid_tree_generation = U64::new(generation);
        }
        raw.flags = U64::new(raw.flags.get() | WRITTEN);
        raw.generation = U64::new(generation);
        raw.root = U64::new(roots.root.logical);
        raw.root_level = roots.root.level;
        raw.chunk_root = U64::new(roots.chunk.logical);
        raw.chunk_root_level = roots.chunk.level;
        raw.chunk_root_generation = U64::new(roots.chunk.generation);
        raw.bytes_used = U64::new(used);

        let newest =
            (0..BACKUPS).max_by_key(|&slot| raw.root_backups[slot].tree_root_generation.get());
        let (total, devices) = (raw.total_bytes, raw.num_devices);
        let backup = &mut raw.root_backups[newest.map_or(0, |slot| (slot + 1) % BACKUPS)];
        backup.as_mut_bytes().fill(0);
        backup.tree_root = U64::new(roots.root.logical);
        backup.tree_root_generation = U64::new(roots.root.generation);
        backup.tree_root_level = roots.root.level;
        backup.chunk_root = U64::new(roots.chunk.logical);
        backup.chunk_root_generation = U64::new(roots.chunk.generation);
        backup.chunk_root_level = roots.chunk.level;
        backup.extent_root = U64::new(roots.extent.logical);
        backup.extent_root_generation = U64::new(roots.extent.generation);
        backup.extent_root_level = roots.extent.level;
        backup.filesystem_root = U64::new(roots.files.logical);
        backup.filesystem_root_generation = U64::new(roots.files.generation);
        backup.filesystem_root_level = roots.files.level;
        backup.device_root = U64::new(roots.device.logical);
        backup.device_root_generation = U64::new(roots.device.generation);
        backup.device_root_level = roots.device.level;
        backup.checksum_root = U64::new(roots.checksum.logical);
        backup.checksum_root_generation = U64::new(roots.checksum.generation);
        backup.checksum_root_level = roots.checksum.level;
        backup.total_bytes = total;
        backup.bytes_used = U64::new(used);
        backup.num_devices = devices;
        Ok(bytes)
    }

    /// Makes `bytes` the superblock of the last transaction. They come from
    /// [`seal`](Self::seal).
    pub(super) fn replace(&mut self, bytes: &[u8]) {
        self.bytes.copy_from_slice(bytes);
    }

    /// The used bytes of the last transaction.
    #[cfg(test)]
    pub(super) fn used(&self) -> Result<u64> {
        Ok(raw(&self.bytes)?.bytes_used.get())
    }

    pub(super) fn devices(&self) -> Result<Vec<RawDeviceItem>> {
        Ok(try_to_vec(&self.devices)?)
    }
}

/// The offsets of the superblocks on a device with `length` bytes.
pub(super) fn places(length: u64) -> impl Iterator<Item = u64> {
    SUPERBLOCK_MIRROR_OFFSETS
        .into_iter()
        .filter(move |offset| offset + (SUPERBLOCK_SIZE as u64) < length)
}

impl<R: ReadAt + WriteAt> Volume<R> {
    /// Writes the superblocks of all devices.
    #[inline(never)]
    pub(super) fn write_superblocks(&self, common: &[u8], items: &[RawDeviceItem]) -> Result<()> {
        let mut bytes = try_to_vec(common)?;
        for (device, item) in self.devices.iter().zip(items) {
            raw_mut(&mut bytes)?.device = *item;
            for place in places(item.total_bytes.get()) {
                raw_mut(&mut bytes)?.physical_address = U64::new(place);
                let sum = self.geometry.checksum.compute(&bytes[32..]);
                bytes[..32].copy_from_slice(&sum);
                device.reader.write_all_at(place, &bytes)?;
            }
        }
        Ok(())
    }
}

/// Reads the newest superblock of a device as it is.
pub(super) fn read_raw<R: ReadAt>(device: &Device<R>, place: u64) -> Result<Vec<u8>> {
    let mut bytes = fsmnt_parser_core::memory::try_zeroed(SUPERBLOCK_SIZE)?;
    device.reader.read_exact_at(place, &mut bytes)?;
    Ok(bytes)
}

/// The size that a superblock states for its device.
pub(super) fn total_bytes(bytes: &[u8]) -> Result<u64> {
    Ok(raw(bytes)?.device.total_bytes.get())
}
