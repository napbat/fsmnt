//! Uniform direct/indirect block-tree descriptors.

use crate::superblock::{ByteOrder, QNX6_MAX_LEVELS, QNX6_UNUSED_BLOCK};
use crate::{Qnx6Error, Result};

/// The fields shared by metadata roots and inode data trees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TreeDescriptor {
    pub(crate) size: u64,
    pub(crate) pointers: [u32; 16],
    pub(crate) levels: u8,
}

impl TreeDescriptor {
    /// An object without content.
    pub(crate) const EMPTY: Self = Self {
        size: 0,
        pointers: [QNX6_UNUSED_BLOCK; 16],
        levels: 0,
    };

    /// Stores the fields at the places that [`parse`](Self::parse) gets.
    pub(crate) fn store(
        &self,
        bytes: &mut [u8],
        size_offset: usize,
        pointers_offset: usize,
        levels_offset: usize,
        order: ByteOrder,
    ) {
        order.write_u64(bytes, size_offset, self.size);
        for (index, pointer) in self.pointers.iter().enumerate() {
            order.write_u32(bytes, pointers_offset + index * 4, *pointer);
        }
        bytes[levels_offset] = self.levels;
    }

    pub(crate) fn parse(
        bytes: &[u8],
        size_offset: usize,
        pointers_offset: usize,
        levels_offset: usize,
        order: ByteOrder,
        tree: &'static str,
    ) -> Result<Self> {
        let mut pointers = [0_u32; 16];
        for (index, pointer) in pointers.iter_mut().enumerate() {
            *pointer = order.read_u32(bytes, pointers_offset + index * 4);
        }
        let levels = bytes[levels_offset];
        if levels > QNX6_MAX_LEVELS {
            return Err(Qnx6Error::InvalidTreeDepth { tree, levels });
        }
        Ok(Self {
            size: order.read_u64(bytes, size_offset),
            pointers,
            levels,
        })
    }

    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    pub(crate) const fn pointers(&self) -> &[u32; 16] {
        &self.pointers
    }

    pub(crate) const fn levels(&self) -> u8 {
        self.levels
    }
}
