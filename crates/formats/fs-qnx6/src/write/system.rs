//! The place of the bitmap and of the inode table.
//!
//! Both trees have fixed blocks at the start of the volume, the system area: the
//! bitmap tree, and then the inode tree. In each tree, an indirect block comes after
//! the indirect blocks below it, and the leaves come last. An area of the same size
//! follows, so each system block has two places. A snapshot has its blocks in any mix
//! of the two. The next snapshot writes a changed block to the other place.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_to_vec, try_zeroed};

use super::Geometry;
use super::blocks::BlockMap;
use crate::io::ReadAt;
use crate::superblock::QNX6_UNUSED_BLOCK;
use crate::tree::TreeDescriptor;
use crate::{Qnx6Error, Qnx6Superblock, Result};

const UNKNOWN: Qnx6Error = Qnx6Error::NotWritable {
    reason: "its bitmap or its inode table has an unknown layout",
};

/// The blocks of one system tree, as numbers in the system area.
#[derive(Clone, Copy)]
pub(super) struct SystemTree {
    start: u32,
    leaves: u32,
    levels: u8,
    /// The indirect blocks whose pointers go to leaves.
    lower: u32,
    /// The indirect blocks above them.
    upper: u32,
    fan_out: u32,
}

impl SystemTree {
    fn new(start: u32, leaves: u32, fan_out: u32) -> Result<Self> {
        let (levels, lower, upper) = if leaves <= 16 {
            (0, 0, 0)
        } else if leaves.div_ceil(fan_out) <= 16 {
            (1, leaves.div_ceil(fan_out), 0)
        } else {
            let lower = leaves.div_ceil(fan_out);
            (2, lower, lower.div_ceil(fan_out))
        };
        if upper > 16 {
            return Err(UNKNOWN);
        }
        Ok(Self {
            start,
            leaves,
            levels,
            lower,
            upper,
            fan_out,
        })
    }

    const fn length(&self) -> u32 {
        self.lower + self.upper + self.leaves
    }

    pub(super) const fn leaves(&self) -> u32 {
        self.leaves
    }

    pub(super) const fn leaf(&self, index: u32) -> u32 {
        self.start + self.lower + self.upper + index
    }

    const fn lower(&self, index: u32) -> u32 {
        let before = if self.upper == 0 {
            0
        } else {
            index / self.fan_out
        };
        self.start + index + before
    }

    fn upper(&self, index: u32) -> u32 {
        self.start + ((index + 1) * self.fan_out).min(self.lower) + index
    }

    /// The blocks whose numbers the descriptor has.
    fn roots(&self) -> impl Iterator<Item = u32> + '_ {
        let count = [self.leaves, self.lower, self.upper][usize::from(self.levels)];
        (0..count).map(|index| match self.levels {
            0 => self.leaf(index),
            1 => self.lower(index),
            _ => self.upper(index),
        })
    }

    /// Calls `visit` with each indirect block and its children, from the leaves up.
    fn visit_parents(
        &self,
        mut visit: impl FnMut(u32, &mut dyn Iterator<Item = u32>) -> Result<()>,
    ) -> Result<()> {
        for index in 0..self.lower {
            let first = index * self.fan_out;
            let last = (first + self.fan_out).min(self.leaves);
            visit(
                self.lower(index),
                &mut (first..last).map(|leaf| self.leaf(leaf)),
            )?;
        }
        for index in 0..self.upper {
            let first = index * self.fan_out;
            let last = (first + self.fan_out).min(self.lower);
            visit(
                self.upper(index),
                &mut (first..last).map(|lower| self.lower(lower)),
            )?;
        }
        Ok(())
    }
}

/// The system area, and the place of each of its blocks.
pub(super) struct System {
    pub(super) bitmap: SystemTree,
    pub(super) inodes: SystemTree,
    /// The blocks of one half.
    length: u32,
    /// One bit for each system block: whether it is in the second half.
    places: Vec<u64>,
}

/// The places of the next snapshot.
pub(super) struct SystemChange {
    places: Vec<u64>,
    /// The new blocks, by their place in the volume.
    pub(super) blocks: BlockMap,
}

fn is_second(places: &[u64], block: u32) -> bool {
    places[block as usize / 64] & (1 << (block % 64)) != 0
}

impl System {
    /// Finds the area from the sizes alone, for a volume with `blocks` blocks.
    pub(super) fn measure(superblock: &Qnx6Superblock) -> Result<Self> {
        let block_size = superblock.block_size();
        let bitmap = superblock.num_blocks().div_ceil(block_size * 8);
        let inodes = superblock.num_inodes().div_ceil(block_size / 128);
        let bitmap = SystemTree::new(0, bitmap, block_size / 4)?;
        let inodes = SystemTree::new(bitmap.length(), inodes, block_size / 4)?;
        let length = bitmap.length() + inodes.length();
        if length
            .checked_mul(2)
            .is_none_or(|length| length >= superblock.num_blocks())
        {
            return Err(UNKNOWN);
        }
        let words = length.div_ceil(64) as usize;
        let mut places = Vec::new();
        places.try_reserve_exact(words)?;
        places.resize(words, 0);
        Ok(Self {
            bitmap,
            inodes,
            length,
            places,
        })
    }

    /// The blocks of both halves.
    pub(super) const fn size(&self) -> u32 {
        2 * self.length
    }

    /// Reads the places of the blocks, and checks that the trees are as expected.
    pub(super) fn load(
        &mut self,
        source: &impl ReadAt,
        geometry: Geometry,
        superblock: &Qnx6Superblock,
    ) -> Result<()> {
        let trees = [
            (self.bitmap, superblock.bitmap_root().tree()),
            (self.inodes, superblock.inode_root().tree()),
        ];
        let mut bytes = try_zeroed(geometry.size())?;
        for (tree, descriptor) in trees {
            let leaves = descriptor.size().div_ceil(u64::from(geometry.block_size));
            if descriptor.levels() != tree.levels || leaves != u64::from(tree.leaves) {
                return Err(UNKNOWN);
            }
            for (block, pointer) in tree.roots().zip(descriptor.pointers()) {
                self.set_place(block, *pointer)?;
            }
            // From the top down, because the place of a parent comes first.
            for level in (1..=tree.levels).rev() {
                let is_upper = level == 2;
                for index in 0..if is_upper { tree.upper } else { tree.lower } {
                    let parent = if is_upper {
                        tree.upper(index)
                    } else {
                        tree.lower(index)
                    };
                    source.read_exact_at(geometry.offset(self.place(parent)), &mut bytes)?;
                    let first = index * tree.fan_out;
                    let count = if is_upper { tree.lower } else { tree.leaves };
                    for child in first..(first + tree.fan_out).min(count) {
                        let slot = (child - first) as usize * 4;
                        let pointer = geometry.order.read_u32(&bytes, slot);
                        let block = if is_upper {
                            tree.lower(child)
                        } else {
                            tree.leaf(child)
                        };
                        self.set_place(block, pointer)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn set_place(&mut self, block: u32, pointer: u32) -> Result<()> {
        if pointer == block + self.length {
            self.places[block as usize / 64] |= 1 << (block % 64);
        } else if pointer != block {
            return Err(UNKNOWN);
        }
        Ok(())
    }

    /// The block of the volume where a system block is.
    pub(super) fn place(&self, block: u32) -> u32 {
        self.place_in(&self.places, block)
    }

    fn place_in(&self, places: &[u64], block: u32) -> u32 {
        if is_second(places, block) {
            block + self.length
        } else {
            block
        }
    }

    /// Starts a snapshot, in which the blocks of `leaves` have new content.
    pub(super) fn change(
        &self,
        geometry: Geometry,
        leaves: impl Iterator<Item = (u32, Result<Vec<u8>>)>,
    ) -> Result<SystemChange> {
        let mut places = try_to_vec(&self.places)?;
        let mut blocks = BlockMap::new();
        for (leaf, bytes) in leaves {
            places[leaf as usize / 64] ^= 1 << (leaf % 64);
            blocks.insert(self.place_in(&places, leaf), bytes?)?;
        }
        for tree in [self.bitmap, self.inodes] {
            tree.visit_parents(|parent, children| {
                let mut bytes = try_zeroed(geometry.size())?;
                bytes.fill(0xFF);
                let mut is_changed = false;
                for (index, child) in children.enumerate() {
                    is_changed |= is_second(&places, child) != is_second(&self.places, child);
                    let pointer = self.place_in(&places, child);
                    geometry.order.write_u32(&mut bytes, index * 4, pointer);
                }
                if is_changed {
                    places[parent as usize / 64] ^= 1 << (parent % 64);
                    blocks.insert(self.place_in(&places, parent), bytes)?;
                }
                Ok(())
            })?;
        }
        Ok(SystemChange { places, blocks })
    }

    /// The pointers of the descriptor of `tree` in the new snapshot.
    pub(super) fn pointers(&self, change: &SystemChange, tree: SystemTree) -> [u32; 16] {
        let mut pointers = TreeDescriptor::EMPTY.pointers;
        debug_assert_eq!(pointers[0], QNX6_UNUSED_BLOCK);
        for (pointer, block) in pointers.iter_mut().zip(tree.roots()) {
            *pointer = self.place_in(&change.places, block);
        }
        pointers
    }

    /// Uses the places of the new snapshot from now on.
    pub(super) fn apply(&mut self, change: &mut SystemChange) {
        self.places = core::mem::take(&mut change.places);
    }
}
