//! One change of the metadata: all of it, or nothing.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_to_vec, try_zeroed};

use super::blocks::BlockMap;
use super::file::Qnx6Handle;
use super::space::{Run, push_block};
use super::{Geometry, Metadata};
use crate::inode::{QNX6_INODE_SIZE, Qnx6Inode};
use crate::io::ReadAt;
use crate::superblock::SuperblockCopy;
use crate::tree::TreeDescriptor;
use crate::{Qnx6Error, Result};

/// Reads the blocks of the next snapshot.
pub(super) trait Blocks {
    fn geometry(&self) -> Geometry;

    /// Returns a block that is not on the source yet.
    fn in_memory(&self, number: u32) -> Option<&[u8]>;

    /// Returns the place of a block of the inode table, and its bytes if they are not
    /// on the source yet.
    fn inodes_in_memory(&self, index: u32) -> (u32, Option<&[u8]>);

    /// Reads a block of the source.
    fn fetch(&self, number: u32, buffer: &mut Vec<u8>) -> Result<()>;

    /// Returns a block outside the system area. `buffer` holds it if it is not in
    /// memory already.
    fn block<'b>(&'b self, number: u32, buffer: &'b mut Vec<u8>) -> Result<&'b [u8]> {
        if let Some(bytes) = self.in_memory(number) {
            return Ok(bytes);
        }
        self.fetch(number, buffer)?;
        Ok(buffer)
    }

    /// Copies a block into `buffer`.
    fn load(&self, number: u32, buffer: &mut Vec<u8>) -> Result<()> {
        match self.in_memory(number) {
            Some(bytes) => copy_to(bytes, buffer),
            None => self.fetch(number, buffer),
        }
    }

    /// Returns a block of the inode table.
    fn inode_block<'b>(&'b self, index: u32, buffer: &'b mut Vec<u8>) -> Result<&'b [u8]> {
        let (place, in_memory) = self.inodes_in_memory(index);
        if let Some(bytes) = in_memory {
            return Ok(bytes);
        }
        self.fetch(place, buffer)?;
        Ok(buffer)
    }

    /// The number of inodes, used or not.
    fn inode_count(&self) -> u32;

    /// Checks the number of a block that an object can have.
    fn check(&self, number: u32) -> Result<u32> {
        let geometry = self.geometry();
        if number < geometry.system || number >= geometry.blocks {
            return Err(Qnx6Error::InvalidBlockPointer {
                block: number,
                maximum: geometry.blocks,
            });
        }
        Ok(number)
    }

    /// The block and the offset in it of an inode record.
    fn inode_place(&self, number: u32) -> Result<(u32, usize)> {
        let maximum = self.inode_count();
        if number == 0 || number > maximum {
            return Err(Qnx6Error::InvalidInodeNumber {
                inode: number,
                maximum,
            });
        }
        let in_block = self.geometry().size() / QNX6_INODE_SIZE;
        let index = (number - 1) as usize;
        let offset = index % in_block * QNX6_INODE_SIZE;
        Ok(((number - 1) / self.geometry().inodes_in_block(), offset))
    }

    /// Reads an inode, which can be free.
    fn inode_record(&self, number: u32, buffer: &mut Vec<u8>) -> Result<Qnx6Inode> {
        let (block, offset) = self.inode_place(number)?;
        let bytes = self.inode_block(block, buffer)?;
        let record = &bytes[offset..offset + QNX6_INODE_SIZE];
        // The writer only knows the next snapshot, so the copy has no meaning.
        Qnx6Inode::from_bytes(
            number,
            SuperblockCopy::Primary,
            record,
            self.geometry().order,
        )
    }

    /// Reads the inode of an object.
    fn inode(&self, number: u32) -> Result<Qnx6Inode> {
        let inode = self.inode_record(number, &mut Vec::new())?;
        if inode.is_allocated() {
            Ok(inode)
        } else {
            Err(Qnx6Error::NotFound)
        }
    }
}

fn copy_to(bytes: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
    buffer.clear();
    buffer.try_reserve_exact(bytes.len())?;
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn fetch(
    source: &impl ReadAt,
    geometry: Geometry,
    number: u32,
    buffer: &mut Vec<u8>,
) -> Result<()> {
    if buffer.len() != geometry.size() {
        *buffer = try_zeroed(geometry.size())?;
    }
    Ok(source.read_exact_at(geometry.offset(number), buffer)?)
}

/// The metadata between two changes.
pub(super) struct View<'m, S> {
    pub(super) metadata: &'m Metadata,
    pub(super) source: &'m S,
}

impl<S: ReadAt> Blocks for View<'_, S> {
    fn geometry(&self) -> Geometry {
        self.metadata.geometry
    }

    fn in_memory(&self, number: u32) -> Option<&[u8]> {
        self.metadata.block_in_memory(number)
    }

    fn inodes_in_memory(&self, index: u32) -> (u32, Option<&[u8]>) {
        self.metadata.inodes_in_memory(index)
    }

    fn fetch(&self, number: u32, buffer: &mut Vec<u8>) -> Result<()> {
        fetch(self.source, self.metadata.geometry, number, buffer)
    }

    fn inode_count(&self) -> u32 {
        self.metadata.inode_count
    }
}

/// A change that is not part of the next snapshot yet. Without
/// [`finish`](Self::finish), it leaves nothing behind.
pub(super) struct Change<'m, S> {
    pub(super) metadata: &'m mut Metadata,
    source: &'m S,
    /// The changed blocks, and the changed blocks of the inode table.
    blocks: BlockMap,
    inodes: BlockMap,
    /// New blocks.
    taken: Vec<Run>,
    /// Blocks that a request took before the change.
    adopted: Vec<Run>,
    freed: Vec<Run>,
    /// The blocks of a removed file that has a handle.
    retired: Vec<Run>,
    /// How many blocks must stay free.
    keep: u32,
    /// Whether the change is for a removed file, which no snapshot has.
    is_hidden: bool,
    /// An object that loses its last name, and whether its blocks stay for a handle.
    pub(super) removed: Option<(u32, bool)>,
    /// The handle of a new file, and its inode.
    pub(super) created: Option<(Qnx6Handle, u32)>,
    pub(super) long_names: TreeDescriptor,
    /// No long name before this index is free.
    pub(super) next_long_name: u32,
    pub(super) free_inodes: u32,
    /// No inode before this one is free.
    pub(super) next_inode: u32,
}

impl<'m, S: ReadAt> Change<'m, S> {
    pub(super) fn new(metadata: &'m mut Metadata, source: &'m S) -> Self {
        Self {
            blocks: BlockMap::new(),
            inodes: BlockMap::new(),
            taken: Vec::new(),
            adopted: Vec::new(),
            freed: Vec::new(),
            retired: Vec::new(),
            keep: 0,
            is_hidden: false,
            removed: None,
            created: None,
            long_names: metadata.long_names,
            next_long_name: metadata.next_long_name,
            free_inodes: metadata.free_inodes,
            next_inode: metadata.next_inode,
            metadata,
            source,
        }
    }

    /// Leaves the blocks of the reserve to the changes that free space.
    pub(super) fn keep_reserve(&mut self) {
        self.keep = self.metadata.reserve;
    }

    /// Leaves a part of the reserve, so that a full volume can still free space.
    pub(super) fn keep_half(&mut self) {
        self.keep = self.metadata.reserve / 2;
    }

    pub(super) fn hide(&mut self) {
        self.is_hidden = true;
    }

    /// Takes a new block, and fills it with `byte`.
    pub(super) fn new_block(&mut self, byte: u8) -> Result<u32> {
        let mut bytes = try_zeroed(self.geometry().size())?;
        bytes.fill(byte);
        self.new_block_with(bytes)
    }

    fn new_block_with(&mut self, bytes: Vec<u8>) -> Result<u32> {
        if self.metadata.space.free() <= self.keep {
            return Err(Qnx6Error::DiskFull);
        }
        let mut runs = Vec::new();
        runs.try_reserve(1)?;
        self.taken.try_reserve(1)?;
        self.blocks.reserve(1)?;
        self.metadata.space.allocate(1, &mut runs)?;
        let Some(&run) = runs.first() else {
            return Err(Qnx6Error::DiskFull);
        };
        self.taken.push(run);
        self.blocks.put(run.start, bytes);
        Ok(run.start)
    }

    /// Makes a block ready for [`bytes`](Self::bytes), and returns its new number.
    /// A block of a snapshot stays as it is, and the change gets a copy.
    pub(super) fn edit(&mut self, number: u32) -> Result<u32> {
        if self.blocks.contains(number) {
            return Ok(number);
        }
        self.check(number)?;
        if !self.metadata.space.has_owner(number) {
            return Err(Qnx6Error::DamagedBitmap(number));
        }
        let mut bytes = Vec::new();
        self.load(number, &mut bytes)?;
        if self.metadata.space.is_fresh(number) {
            self.blocks.insert(number, bytes)?;
            return Ok(number);
        }
        let new = self.new_block_with(bytes)?;
        self.free(number)?;
        Ok(new)
    }

    /// The content of a block of this change.
    pub(super) fn bytes(&mut self, number: u32) -> Result<&mut [u8]> {
        self.blocks
            .get_mut(number)
            .ok_or(Qnx6Error::DamagedBitmap(number))
    }

    /// Frees a block when the change is complete.
    pub(super) fn free(&mut self, number: u32) -> Result<()> {
        self.check(number)?;
        if !self.metadata.space.has_owner(number) {
            return Err(Qnx6Error::DamagedBitmap(number));
        }
        push_block(&mut self.freed, number)
    }

    /// Leaves a block to the handles of a removed file.
    pub(super) fn retire(&mut self, number: u32) -> Result<()> {
        self.check(number)?;
        if !self.metadata.space.has_owner(number) {
            return Err(Qnx6Error::DamagedBitmap(number));
        }
        push_block(&mut self.retired, number)
    }

    /// Uses blocks that a request took before.
    pub(super) fn adopt(&mut self, runs: &[Run]) -> Result<()> {
        self.adopted = try_to_vec(runs)?;
        Ok(())
    }

    /// The bytes of an inode record, to change them.
    pub(super) fn inode_bytes(&mut self, number: u32) -> Result<&mut [u8]> {
        let (block, offset) = self.inode_place(number)?;
        if !self.inodes.contains(block) {
            let mut bytes = Vec::new();
            match self.inodes_in_memory(block) {
                (_, Some(found)) => copy_to(found, &mut bytes)?,
                (place, None) => self.fetch(place, &mut bytes)?,
            }
            self.inodes.insert(block, bytes)?;
        }
        let bytes = self.inodes.get_mut(block).ok_or(Qnx6Error::NotFound)?;
        Ok(&mut bytes[offset..offset + QNX6_INODE_SIZE])
    }

    /// Makes the change a part of the next snapshot.
    pub(super) fn finish(mut self) -> Result<()> {
        let metadata = &mut *self.metadata;
        metadata.blocks.reserve(self.blocks.len())?;
        metadata.inodes.reserve(self.inodes.len())?;
        // Nothing fails from here on.
        let new = self.taken.drain(..).chain(self.adopted.drain(..));
        if !self.is_hidden {
            new.for_each(|run| metadata.space.adopt(run));
        }
        for run in &self.retired {
            metadata.space.retire(*run);
        }
        for run in &self.freed {
            metadata.space.release(*run);
        }
        if self.blocks.len() + self.inodes.len() + self.freed.len() > 0 {
            metadata.changes += 1;
        }
        metadata.blocks.append(&mut self.blocks);
        metadata.inodes.append(&mut self.inodes);
        if !self.freed.is_empty() {
            metadata.forget_free_blocks();
        }
        if let Some((number, has_blocks)) = self.removed {
            metadata.note_removed(number, has_blocks);
        }
        if let Some((handle, number)) = &self.created {
            metadata.note_created(handle, *number);
        }
        metadata.long_names = self.long_names;
        metadata.next_long_name = self.next_long_name;
        metadata.free_inodes = self.free_inodes;
        metadata.next_inode = self.next_inode;
        Ok(())
    }
}

impl<S> Drop for Change<'_, S> {
    fn drop(&mut self) {
        for run in &self.taken {
            self.metadata.space.release(*run);
        }
    }
}

impl<S: ReadAt> Blocks for Change<'_, S> {
    fn geometry(&self) -> Geometry {
        self.metadata.geometry
    }

    fn in_memory(&self, number: u32) -> Option<&[u8]> {
        let own = self.blocks.get(number);
        own.or_else(|| self.metadata.block_in_memory(number))
    }

    fn inodes_in_memory(&self, index: u32) -> (u32, Option<&[u8]>) {
        let (place, in_memory) = self.metadata.inodes_in_memory(index);
        (place, self.inodes.get(index).or(in_memory))
    }

    fn fetch(&self, number: u32, buffer: &mut Vec<u8>) -> Result<()> {
        fetch(self.source, self.metadata.geometry, number, buffer)
    }

    fn inode_count(&self) -> u32 {
        self.metadata.inode_count
    }
}
