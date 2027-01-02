//! Names, and the tree with the long ones.

use alloc::vec::Vec;

use super::change::{Blocks, Change};
use super::tree::{Cursor, locate, read};
use crate::fs::{LONG_NAME_MARKER, LONG_NAME_MAX, SHORT_NAME_MAX, long_name_checksum};
use crate::io::ReadAt;
use crate::{Qnx6Error, Result};

/// The size of a directory slot.
pub(super) const SLOT: usize = 32;

/// Checks the name of a new entry. QNX permits all bytes of valid UTF-8 apart from the
/// null byte and the slash.
pub(super) fn check(name: &[u8]) -> Result<()> {
    let is_special = matches!(name, b"" | b"." | b"..");
    let has_forbidden = name.iter().any(|byte| matches!(byte, 0 | b'/'));
    if is_special
        || has_forbidden
        || name.len() > usize::from(LONG_NAME_MAX)
        || core::str::from_utf8(name).is_err()
    {
        return Err(Qnx6Error::InvalidName);
    }
    Ok(())
}

/// The checksum of a long name as QNX stores it.
pub(super) fn checksum(name: &[u8]) -> u32 {
    match long_name_checksum(name) {
        0 => u32::MAX,
        checksum => checksum,
    }
}

/// Returns the index of the long name of a slot.
pub(super) fn long_name_of(blocks: &impl Blocks, slot: &[u8; SLOT]) -> Option<u32> {
    (slot[4] == LONG_NAME_MARKER).then(|| blocks.geometry().order.read_u32(slot, 8))
}

/// Reads the name of a slot.
pub(super) fn read_name<'b>(
    blocks: &impl Blocks,
    long_names: &crate::tree::TreeDescriptor,
    slot: &'b [u8; SLOT],
    cursor: &mut Cursor,
    buffer: &'b mut Vec<u8>,
) -> Result<&'b [u8]> {
    let Some(index) = long_name_of(blocks, slot) else {
        let length = usize::from(slot[4].min(SHORT_NAME_MAX));
        return Ok(&slot[5..5 + length]);
    };
    let geometry = blocks.geometry();
    let offset = u64::from(index) * u64::from(geometry.block_size);
    if offset + u64::from(geometry.block_size) > long_names.size {
        return Err(Qnx6Error::MetadataTooShort {
            tree: "long-filename",
            offset,
            end: offset + u64::from(geometry.block_size),
        });
    }
    let mut length = [0; 2];
    read(blocks, long_names, offset, &mut length, cursor)?;
    let length = geometry.order.read_u16(&length, 0);
    if length > LONG_NAME_MAX || u32::from(length) + 2 > geometry.block_size {
        return Err(Qnx6Error::InvalidLongName { index, length });
    }
    buffer.clear();
    buffer.try_reserve(length.into())?;
    buffer.resize(length.into(), 0);
    read(blocks, long_names, offset + 2, buffer, cursor)?;
    Ok(buffer)
}

impl<S: ReadAt> Change<'_, S> {
    /// Makes the slot of a new entry. It stores a long name.
    pub(super) fn new_slot(&mut self, inode: u32, name: &[u8]) -> Result<[u8; SLOT]> {
        let order = self.geometry().order;
        let mut slot = [0; SLOT];
        order.write_u32(&mut slot, 0, inode);
        match u8::try_from(name.len()) {
            Ok(length) if length <= SHORT_NAME_MAX => {
                slot[4] = length;
                slot[5..5 + name.len()].copy_from_slice(name);
            }
            _ => {
                slot[4] = LONG_NAME_MARKER;
                order.write_u32(&mut slot, 8, self.add_long_name(name)?);
                if self.metadata.has_checksums {
                    order.write_u32(&mut slot, 12, checksum(name));
                }
            }
        }
        Ok(slot)
    }

    fn add_long_name(&mut self, name: &[u8]) -> Result<u32> {
        let geometry = self.geometry();
        let length = u16::try_from(name.len()).map_err(|_| Qnx6Error::InvalidName)?;
        let block_size = u64::from(geometry.block_size);
        let mut tree = self.long_names;
        let count = u32::try_from(tree.size.div_ceil(block_size))
            .map_err(|_| Qnx6Error::Overflow("long-filename count"))?;
        let mut cursor = Cursor::try_new()?;
        let mut index = self.next_long_name.min(count);
        while index < count && locate(self, &tree, index.into(), &mut cursor)?.is_some() {
            index += 1;
        }
        let block = self.edit_leaf(&mut tree, index.into())?;
        let bytes = self.bytes(block)?;
        bytes.fill(0);
        geometry.order.write_u16(bytes, 0, length);
        bytes[2..2 + name.len()].copy_from_slice(name);
        tree.size = tree.size.max((u64::from(index) + 1) * block_size);
        self.long_names = tree;
        self.next_long_name = index + 1;
        Ok(index)
    }

    /// Frees the block of a long name.
    pub(super) fn remove_long_name(&mut self, index: u32) -> Result<()> {
        let block_size = u64::from(self.geometry().block_size);
        let mut tree = self.long_names;
        let end = (u64::from(index) + 1) * block_size;
        if end > tree.size {
            return Ok(());
        }
        if end == tree.size {
            self.cut(&mut tree, index.into())?;
            tree.size = end - block_size;
        } else if locate(self, &tree, index.into(), &mut *Cursor::try_new()?)?.is_some() {
            self.punch(&mut tree, index.into())?;
        }
        self.long_names = tree;
        self.next_long_name = self.next_long_name.min(index);
        Ok(())
    }
}
