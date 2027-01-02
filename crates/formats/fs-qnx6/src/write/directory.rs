//! The slots of a directory.

use alloc::vec::Vec;

use super::change::{Blocks, Change};
use super::name::{SLOT, checksum, long_name_of, read_name};
use super::tree::{Cursor, locate};
use crate::fs::{LONG_NAME_MARKER, SHORT_NAME_MAX};
use crate::inode::Qnx6Inode;
use crate::io::ReadAt;
use crate::tree::TreeDescriptor;
use crate::{Qnx6Error, Result};

/// The entry of a name.
#[derive(Clone, Copy)]
pub(super) struct Entry {
    /// The index of the slot.
    pub(super) slot: u64,
    pub(super) inode: u32,
    long_name: Option<u32>,
}

/// The result of the search for a name.
pub(super) struct Search {
    pub(super) entry: Option<Entry>,
    /// The first slot without an entry. It can be after the last one.
    free: u64,
}

/// What a search needs to know about the volume.
#[derive(Clone, Copy)]
pub(super) struct Names<'t> {
    pub(super) tree: &'t TreeDescriptor,
    pub(super) has_checksums: bool,
}

/// Calls `visit` with the index and the bytes of each slot, until it returns `false`.
pub(super) fn visit_slots<B: Blocks>(
    blocks: &B,
    directory: &Qnx6Inode,
    mut visit: impl FnMut(u64, &[u8; SLOT]) -> Result<bool>,
) -> Result<()> {
    let geometry = blocks.geometry();
    let tree = directory.tree();
    if !directory.file_type().is_directory() {
        return Err(Qnx6Error::NotADirectory(directory.number()));
    }
    let maximum = u64::from(geometry.blocks) * u64::from(geometry.block_size);
    if tree.size > maximum {
        return Err(Qnx6Error::InvalidDirectorySize {
            inode: directory.number(),
            size: tree.size,
            maximum,
        });
    }
    let mut cursor = Cursor::try_new()?;
    let mut buffer = Vec::new();
    let in_block = u64::from(geometry.block_size) / SLOT as u64;
    let count = tree.size / SLOT as u64;
    for index in 0..count.div_ceil(in_block) {
        let block = locate(blocks, tree, index, &mut cursor)?;
        let block = block.ok_or(Qnx6Error::InvalidDirectoryEntry {
            offset: index * u64::from(geometry.block_size),
            reason: "the directory has a hole",
        })?;
        let (slots, _) = blocks.block(block, &mut buffer)?.as_chunks::<SLOT>();
        for (slot, bytes) in (index * in_block..count).zip(slots) {
            if !visit(slot, bytes)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The inode of a slot, or `None` if it has no entry.
pub(super) fn inode_of(blocks: &impl Blocks, index: u64, slot: &[u8; SLOT]) -> Result<Option<u32>> {
    let inode = blocks.geometry().order.read_u32(slot, 0);
    if inode == 0 || slot[4] == 0 {
        return Ok(None);
    }
    if slot[4] > SHORT_NAME_MAX && slot[4] != LONG_NAME_MARKER {
        return Err(Qnx6Error::InvalidDirectoryEntry {
            offset: index * SLOT as u64,
            reason: "name length is neither inline nor the long-name marker",
        });
    }
    Ok(Some(inode))
}

/// Looks for a name.
pub(super) fn search<B: Blocks>(
    blocks: &B,
    names: Names<'_>,
    directory: &Qnx6Inode,
    name: &[u8],
) -> Result<Search> {
    let order = blocks.geometry().order;
    let wanted = checksum(name);
    let is_long = name.len() > SHORT_NAME_MAX.into();
    let mut cursor = Cursor::try_new()?;
    let mut buffer = Vec::new();
    let mut free = None;
    let mut entry = None;
    visit_slots(blocks, directory, |index, slot| {
        let Some(inode) = inode_of(blocks, index, slot)? else {
            free = free.or(Some(index));
            return Ok(true);
        };
        let long_name = long_name_of(blocks, slot);
        // The checksum saves the read of most other names.
        let is_other = long_name.is_some() != is_long
            || (is_long && names.has_checksums && order.read_u32(slot, 12) != wanted);
        if is_other || read_name(blocks, names.tree, slot, &mut cursor, &mut buffer)? != name {
            return Ok(true);
        }
        entry = Some(Entry {
            slot: index,
            inode,
            long_name,
        });
        Ok(false)
    })?;
    Ok(Search {
        entry,
        free: free.unwrap_or(directory.size() / SLOT as u64),
    })
}

/// Whether a directory has no entries apart from `.` and `..`.
pub(super) fn is_empty<B: Blocks>(blocks: &B, directory: &Qnx6Inode) -> Result<bool> {
    let mut is_empty = true;
    visit_slots(blocks, directory, |index, slot| {
        if inode_of(blocks, index, slot)?.is_some() {
            is_empty = matches!((slot[4], slot[5], slot[6]), (1, b'.', _) | (2, b'.', b'.'));
        }
        Ok(is_empty)
    })?;
    Ok(is_empty)
}

impl<S: ReadAt> Change<'_, S> {
    pub(super) fn search(&self, directory: &Qnx6Inode, name: &[u8]) -> Result<Search> {
        let names = Names {
            tree: &self.long_names,
            has_checksums: self.metadata.has_checksums,
        };
        search(self, names, directory, name)
    }

    /// Returns the bytes of a slot, to change them. The directory can become longer by
    /// one block.
    fn slot(&mut self, directory: u32, index: u64) -> Result<&mut [u8]> {
        let block_size = u64::from(self.geometry().block_size);
        let in_block = block_size / SLOT as u64;
        let mut tree = *self.inode(directory)?.tree();
        let block = self.edit_leaf(&mut tree, index / in_block)?;
        // A directory has whole blocks.
        tree.size = tree.size.max((index / in_block + 1) * block_size);
        self.store_tree(directory, &tree)?;
        let start = usize::try_from(index % in_block).unwrap_or(0) * SLOT;
        Ok(&mut self.bytes(block)?[start..start + SLOT])
    }

    /// Adds an entry to a directory in which `search` did not find the name.
    pub(super) fn add_entry(
        &mut self,
        directory: u32,
        search: &Search,
        name: &[u8],
        inode: u32,
    ) -> Result<()> {
        let bytes = self.new_slot(inode, name)?;
        self.slot(directory, search.free)?.copy_from_slice(&bytes);
        Ok(())
    }

    /// Removes an entry. Like QNX, it leaves the name in the slot.
    pub(super) fn remove_entry(&mut self, directory: u32, entry: &Entry) -> Result<()> {
        self.point_entry(directory, entry.slot, 0)?;
        match entry.long_name {
            Some(index) => self.remove_long_name(index),
            None => Ok(()),
        }
    }

    /// Gives the entry of a slot another inode.
    pub(super) fn point_entry(&mut self, directory: u32, slot: u64, inode: u32) -> Result<()> {
        let order = self.geometry().order;
        order.write_u32(self.slot(directory, slot)?, 0, inode);
        Ok(())
    }
}
