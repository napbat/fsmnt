//! Finds, adds, changes and removes directory entries.

use core::ops::Range;

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_push, try_to_vec};

use super::change::Change;
use super::inline::entry_regions;
use crate::error::{ExtError, Result};
use crate::inode::InodeFlags;
use crate::io::{Read, Seek};
use crate::orphan::htree_mutate::{HtreeSurgeon, LeafEntry, directory_block};
use crate::orphan::mutator::{DirReplayOutcome, EntryRef, find_dir_entry};

/// Where an entry is.
enum Place {
    /// In a part of the inode of the directory.
    Inode(Range<usize>),
    /// In a block of the volume.
    Block(u64),
}

/// The offset of the `..` entry in the first block of a directory.
const PARENT: usize = 12;

/// An entry that exists.
pub(super) struct Found {
    place: Place,
    offset: usize,
    inode: u32,
}

/// The type of a file in a directory entry.
pub(super) const fn entry_type(mode: u16) -> u8 {
    match mode >> 12 {
        0x8 => 1,
        0x4 => 2,
        0x2 => 3,
        0x6 => 4,
        0x1 => 5,
        0xC => 6,
        0xA => 7,
        _ => 0,
    }
}

impl Change<'_> {
    /// Finds the entry `name`, which must exist.
    fn find_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        name: &[u8],
    ) -> Result<Found> {
        let inode = self.inode(fs, directory)?;
        let has_filetype = self.ext.has_filetype();
        if inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
            let bytes = self.mutator.current_inode_bytes(fs, directory)?;
            for region in entry_regions(&bytes, directory)? {
                let entries = &bytes[region.clone()];
                if let Some((offset, inode)) =
                    find_dir_entry(entries, has_filetype, directory, name)?
                {
                    let place = Place::Inode(region);
                    return Ok(Found {
                        place,
                        offset,
                        inode,
                    });
                }
            }
            return Err(ExtError::NotFound);
        }
        let in_index =
            HtreeSurgeon::new(self.ext, fs, &mut self.mutator).find_entry(directory, name)?;
        if let Some(entry) = in_index {
            return Ok(Found {
                place: Place::Block(entry.physical),
                offset: entry.offset,
                inode: entry.inode,
            });
        }
        let dir = self.mutator.current_dir_inode(fs, directory)?;
        let blocks = dir.block_count(self.ext.block_size());
        for logical in 0..blocks.min(self.ext.blocks_count) {
            let logical =
                u32::try_from(logical).map_err(|_| ExtError::BlockOutOfRange { block: logical })?;
            let physical = self.mutator.resolve_dir_block(fs, &dir, logical)?;
            let (bytes, _) = self.mutator.current_block_bytes(fs, physical)?;
            if let Some((offset, inode)) = find_dir_entry(&bytes, has_filetype, directory, name)? {
                return Ok(Found {
                    place: Place::Block(physical),
                    offset,
                    inode,
                });
            }
        }
        Err(ExtError::NotFound)
    }

    /// Removes the entry `name`.
    pub(super) fn remove_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        name: &[u8],
    ) -> Result<()> {
        let found = self.find_entry(fs, directory, name)?;
        let entry = EntryRef {
            parent: directory,
            child: found.inode,
            name,
        };
        let removed = match found.place {
            Place::Inode(region) => self.mutator.inline_remove(fs, entry, region)?,
            Place::Block(block) => {
                let generation = self.mutator.current_dir_inode(fs, directory)?.generation();
                self.mutator
                    .dir_leaf_remove(fs, directory, generation, found.inode, name, block)?
            }
        };
        if !removed {
            return Err(ExtError::NotFound);
        }
        Ok(())
    }

    /// Makes the entry `name` name another inode.
    pub(super) fn replace_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        name: &[u8],
        (child, file_type): (u32, u8),
    ) -> Result<()> {
        let inode = self.inode(fs, directory)?;
        if name == b".." && inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
            return self.edit_inode(fs, directory, |bytes| {
                bytes[0x28..0x2C].copy_from_slice(&child.to_le_bytes());
            });
        }
        let found = if name == b".." {
            self.find_parent_entry(fs, directory)?
        } else {
            self.find_entry(fs, directory, name)?
        };
        let has_filetype = self.ext.has_filetype();
        let edit = |entry: &mut [u8]| {
            entry[..4].copy_from_slice(&child.to_le_bytes());
            if has_filetype {
                entry[7] = file_type;
            }
        };
        match found.place {
            Place::Inode(region) => self.edit_inode(fs, directory, |bytes| {
                edit(&mut bytes[region.start + found.offset..]);
            }),
            Place::Block(block) => {
                Ok(self
                    .mutator
                    .edit_directory_entry(fs, directory, (block, found.offset), edit)?)
            }
        }
    }

    /// The `..` entry is always the second one of the first block.
    fn find_parent_entry<T: Read + Seek>(&mut self, fs: &mut T, directory: u32) -> Result<Found> {
        let dir = self.mutator.current_dir_inode(fs, directory)?;
        let physical = self.mutator.resolve_dir_block(fs, &dir, 0)?;
        let (bytes, _) = self.mutator.current_block_bytes(fs, physical)?;
        // The length of the name, and the name. In an index, the entry covers the
        // whole root, which is not a list of entries.
        if bytes[PARENT + 6] != 2 || &bytes[PARENT + 8..PARENT + 10] != b".." {
            return Err(ExtError::InvalidDirectoryEntry {
                inode: directory,
                offset: PARENT as u64,
            });
        }
        Ok(Found {
            place: Place::Block(physical),
            offset: PARENT,
            inode: le_u32(&bytes, PARENT),
        })
    }

    /// Adds an entry. The name must not exist.
    pub(super) fn add_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        name: &[u8],
        (child, file_type): (u32, u8),
    ) -> Result<()> {
        let file_type = if self.ext.has_filetype() {
            file_type
        } else {
            0
        };
        self.count_blocks(fs, directory, |change, fs| {
            change.insert_entry(fs, directory, name, (child, file_type))
        })
    }

    fn insert_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        name: &[u8],
        (child, file_type): (u32, u8),
    ) -> Result<()> {
        let entry = EntryRef {
            parent: directory,
            child,
            name,
        };
        let flags = self.inode(fs, directory)?.flags();
        if flags.contains(InodeFlags::INLINE_DATA_FL) {
            let bytes = self.mutator.current_inode_bytes(fs, directory)?;
            for region in entry_regions(&bytes, directory)? {
                if self.mutator.inline_append(fs, entry, file_type, region)? {
                    return Ok(());
                }
            }
            self.unpack_directory(fs, directory)?;
        }
        if flags.contains(InodeFlags::INDEX_FL) {
            if self.add_indexed(fs, entry, file_type)? {
                return Ok(());
            }
            HtreeSurgeon::new(self.ext, fs, &mut self.mutator).drop_index(directory)?;
        }
        if self.mutator.dir_try_append(fs, entry, file_type)? {
            return Ok(());
        }
        let dir = self.mutator.current_dir_inode(fs, directory)?;
        let can_index = self.has_journal();
        let is_small = dir.block_count(self.ext.block_size()) == 1;
        let mut surgeon = HtreeSurgeon::new(self.ext, fs, &mut self.mutator);
        // See the order of the writes in the module `write`.
        if is_small && self.ext.has_dir_index() && can_index {
            surgeon.make_index(directory)?;
            if surgeon.add_entry(directory, child, name, file_type)? == DirReplayOutcome::Applied {
                return Ok(());
            }
            surgeon.drop_index(directory)?;
        }
        let (_, physical) = surgeon.append_dir_block(&dir)?;
        let entry = LeafEntry {
            inode: child,
            file_type,
            name: try_to_vec(name)?,
            order: 0,
            hash: 0,
        };
        let block = directory_block(self.ext, directory, dir.generation(), &[entry])?;
        self.mutator
            .put_directory_block(physical, directory, block)?;
        Ok(())
    }

    /// Adds an entry to an indexed directory. Returns `false` if the directory
    /// must lose its index.
    fn add_indexed<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        entry: EntryRef<'_>,
        file_type: u8,
    ) -> Result<bool> {
        if !self.ext.has_dir_index() {
            return Ok(false);
        }
        let can_split = self.has_journal();
        let mut surgeon = HtreeSurgeon::new(self.ext, fs, &mut self.mutator);
        let outcome = if can_split {
            surgeon.add_entry(entry.parent, entry.child, entry.name, file_type)?
        } else {
            surgeon.add_without_split(entry, file_type)?
        };
        Ok(outcome == DirReplayOutcome::Applied)
    }

    /// Writes the first block of a new directory.
    pub(super) fn fill_directory<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        parent: u32,
    ) -> Result<()> {
        let generation = self.mutator.current_dir_inode(fs, directory)?.generation();
        let physical = self.count_blocks(fs, directory, |change, fs| {
            change.add_first_block(fs, directory)
        })?;
        let file_type = if self.ext.has_filetype() { 2 } else { 0 };
        let mut entries = Vec::new();
        for (inode, name) in [(directory, &b"."[..]), (parent, b"..")] {
            let entry = LeafEntry {
                inode,
                file_type,
                name: try_to_vec(name)?,
                order: 0,
                hash: 0,
            };
            try_push(&mut entries, entry)?;
        }
        let block = directory_block(self.ext, directory, generation, &entries)?;
        self.mutator
            .put_directory_block(physical, directory, block)?;
        let size = u64::from(self.ext.block_size());
        self.edit_inode(fs, directory, |bytes| super::inode::set_size(bytes, size))
    }
}
