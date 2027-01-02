//! The block trees of files, directories and long names.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_box_with;

use super::change::{Blocks, Change};
use super::space::Run;
use crate::io::ReadAt;
use crate::superblock::{QNX6_MAX_LEVELS, QNX6_UNUSED_BLOCK};
use crate::tree::TreeDescriptor;
use crate::{Qnx6Error, Result};

const MAX_LEVELS: usize = QNX6_MAX_LEVELS as usize;

/// The indirect blocks that a walk used last, one for each level.
#[derive(Default)]
pub(super) struct Cursor {
    levels: [(Option<u32>, Vec<u8>); MAX_LEVELS],
}

impl Cursor {
    pub(super) fn try_new() -> Result<Box<Self>> {
        Ok(try_box_with(Self::default)?)
    }

    /// Returns the pointer at `index` of an indirect block.
    fn pointer(
        &mut self,
        blocks: &impl Blocks,
        depth: usize,
        block: u32,
        index: usize,
    ) -> Result<u32> {
        let (number, bytes) = &mut self.levels[depth];
        if *number != Some(block) {
            *number = None;
            blocks.load(block, bytes)?;
            *number = Some(block);
        }
        Ok(blocks.geometry().order.read_u32(bytes, index * 4))
    }
}

/// The blocks below one pointer of the descriptor.
fn span(fan_out: u32, levels: u8) -> u64 {
    // At most 1024 to the power of 5.
    u64::from(fan_out).pow(levels.into())
}

/// The largest number of blocks of a tree with these levels.
pub(super) fn capacity(fan_out: u32, levels: u8) -> u64 {
    16 * span(fan_out, levels)
}

fn slot(value: u64) -> usize {
    // A pointer index, at most 1023.
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Returns the block at `index`, or `None` for a hole.
pub(super) fn locate(
    blocks: &impl Blocks,
    tree: &TreeDescriptor,
    index: u64,
    cursor: &mut Cursor,
) -> Result<Option<u32>> {
    let fan_out = blocks.geometry().fan_out();
    let mut below = span(fan_out, tree.levels);
    let Some(&root) = tree.pointers.get(slot(index / below)) else {
        return Err(Qnx6Error::TreeCapacityExceeded {
            block: index,
            levels: tree.levels,
        });
    };
    let mut block = root;
    for depth in 0..usize::from(tree.levels) {
        if block == QNX6_UNUSED_BLOCK {
            return Ok(None);
        }
        blocks.check(block)?;
        let rest = index % below;
        below /= u64::from(fan_out);
        block = cursor.pointer(blocks, depth, block, slot(rest / below))?;
    }
    if block == QNX6_UNUSED_BLOCK {
        return Ok(None);
    }
    blocks.check(block).map(Some)
}

/// Reads bytes that are before the end of the tree.
pub(super) fn read(
    blocks: &impl Blocks,
    tree: &TreeDescriptor,
    mut offset: u64,
    mut output: &mut [u8],
    cursor: &mut Cursor,
) -> Result<()> {
    let block_size = u64::from(blocks.geometry().block_size);
    let mut buffer = Vec::new();
    while !output.is_empty() {
        let start = slot(offset % block_size);
        let length = output.len().min(blocks.geometry().size() - start);
        let (now, later) = output.split_at_mut(length);
        match locate(blocks, tree, offset / block_size, cursor)? {
            Some(block) => {
                let bytes = blocks.block(block, &mut buffer)?;
                now.copy_from_slice(&bytes[start..start + length]);
            }
            None => now.fill(0),
        }
        offset += length as u64;
        output = later;
    }
    Ok(())
}

/// Calls `visit` with each block below `root`, and with `root` itself at the end.
fn visit_subtree<B: Blocks>(
    blocks: &mut B,
    root: u32,
    levels: u8,
    visit: &mut impl FnMut(&mut B, u32) -> Result<()>,
) -> Result<()> {
    if root == QNX6_UNUSED_BLOCK {
        return Ok(());
    }
    if levels > 0 {
        let fan_out = blocks.geometry().fan_out() as usize;
        let order = blocks.geometry().order;
        // The next pointer of each open block. A tree has at most five levels.
        let mut path: [(u32, usize, Vec<u8>); MAX_LEVELS] = Default::default();
        let mut depth = 0;
        path[0] = (root, 0, copy(blocks, root)?);
        loop {
            let (number, next, bytes) = &mut path[depth];
            if *next == fan_out {
                let number = *number;
                if depth == 0 {
                    break;
                }
                visit(blocks, number)?;
                depth -= 1;
                continue;
            }
            let child = order.read_u32(bytes, *next * 4);
            *next += 1;
            if child == QNX6_UNUSED_BLOCK {
                continue;
            }
            if depth + 1 == usize::from(levels) {
                visit(blocks, child)?;
            } else {
                depth += 1;
                path[depth] = (child, 0, copy(blocks, child)?);
            }
        }
    }
    visit(blocks, root)
}

fn copy(blocks: &impl Blocks, number: u32) -> Result<Vec<u8>> {
    blocks.check(number)?;
    let mut bytes = Vec::new();
    blocks.load(number, &mut bytes)?;
    Ok(bytes)
}

/// Calls `visit` with each block of the tree.
pub(super) fn visit<B: Blocks>(
    blocks: &mut B,
    tree: &TreeDescriptor,
    mut visit: impl FnMut(&mut B, u32) -> Result<()>,
) -> Result<()> {
    for root in tree.pointers {
        visit_subtree(blocks, root, tree.levels, &mut visit)?;
    }
    Ok(())
}

impl<S: ReadAt> Change<'_, S> {
    fn pointer(&self, block: u32, index: usize) -> Result<u32> {
        let mut buffer = Vec::new();
        let bytes = self.block(block, &mut buffer)?;
        Ok(self.geometry().order.read_u32(bytes, index * 4))
    }

    fn set_pointer(&mut self, block: u32, index: usize, pointer: u32) -> Result<()> {
        let order = self.geometry().order;
        order.write_u32(self.bytes(block)?, index * 4, pointer);
        Ok(())
    }

    /// Makes an indirect block ready for a change, or makes a new one.
    fn edit_indirect(&mut self, pointer: u32) -> Result<u32> {
        if pointer == QNX6_UNUSED_BLOCK {
            self.new_block(0xFF)
        } else {
            self.edit(pointer)
        }
    }

    /// Returns the indirect block with the pointer to the leaf `index`, ready for a
    /// change. A tree without levels has none.
    fn edit_parent(&mut self, tree: &mut TreeDescriptor, index: u64) -> Result<Option<u32>> {
        if tree.levels == 0 {
            return Ok(None);
        }
        let fan_out = u64::from(self.geometry().fan_out());
        let mut below = span(self.geometry().fan_out(), tree.levels);
        let root = slot(index / below);
        let mut block = self.edit_indirect(tree.pointers[root])?;
        tree.pointers[root] = block;
        for _ in 1..tree.levels {
            let rest = index % below;
            below /= fan_out;
            let at = slot(rest / below);
            let old = self.pointer(block, at)?;
            let child = self.edit_indirect(old)?;
            if child != old {
                self.set_pointer(block, at, child)?;
            }
            block = child;
        }
        Ok(Some(block))
    }

    /// Adds levels until the tree can have `count` blocks.
    fn raise(&mut self, tree: &mut TreeDescriptor, count: u64) -> Result<()> {
        let fan_out = self.geometry().fan_out();
        while capacity(fan_out, tree.levels) < count {
            if tree.levels == QNX6_MAX_LEVELS {
                return Err(Qnx6Error::FileTooLarge);
            }
            if tree.pointers != TreeDescriptor::EMPTY.pointers {
                let block = self.new_block(0xFF)?;
                for (index, pointer) in tree.pointers.into_iter().enumerate() {
                    self.set_pointer(block, index, pointer)?;
                }
                tree.pointers = TreeDescriptor::EMPTY.pointers;
                tree.pointers[0] = block;
            }
            tree.levels += 1;
        }
        Ok(())
    }

    /// Puts the blocks of `runs` into the tree from the block `index` on, and frees
    /// the ones in their places.
    pub(super) fn set_blocks(
        &mut self,
        tree: &mut TreeDescriptor,
        mut index: u64,
        runs: &[Run],
    ) -> Result<()> {
        let count: u64 = runs.iter().map(|run| u64::from(run.length)).sum();
        self.raise(tree, index + count)?;
        let fan_out = u64::from(self.geometry().fan_out());
        let mut parent = None;
        for block in runs.iter().flat_map(|run| run.blocks()) {
            let at = if tree.levels == 0 {
                slot(index)
            } else {
                if parent.is_none() || index.is_multiple_of(fan_out) {
                    parent = self.edit_parent(tree, index)?;
                }
                slot(index % fan_out)
            };
            let old = match parent {
                Some(parent) => {
                    let old = self.pointer(parent, at)?;
                    self.set_pointer(parent, at, block)?;
                    old
                }
                None => core::mem::replace(&mut tree.pointers[at], block),
            };
            if old != QNX6_UNUSED_BLOCK {
                self.free(old)?;
            }
            index += 1;
        }
        Ok(())
    }

    /// Makes the leaf at `index` ready for a change, and returns its number. A new
    /// leaf has only zeros.
    pub(super) fn edit_leaf(&mut self, tree: &mut TreeDescriptor, index: u64) -> Result<u32> {
        self.raise(tree, index + 1)?;
        let parent = self.edit_parent(tree, index)?;
        let at = match parent {
            Some(_) => slot(index % u64::from(self.geometry().fan_out())),
            None => slot(index),
        };
        let old = match parent {
            Some(parent) => self.pointer(parent, at)?,
            None => tree.pointers[at],
        };
        let new = if old == QNX6_UNUSED_BLOCK {
            self.new_block(0)?
        } else {
            self.edit(old)?
        };
        match parent {
            Some(parent) => self.set_pointer(parent, at, new)?,
            None => tree.pointers[at] = new,
        }
        Ok(new)
    }

    /// Frees the leaf at `index`, and leaves a hole.
    pub(super) fn punch(&mut self, tree: &mut TreeDescriptor, index: u64) -> Result<()> {
        let parent = self.edit_parent(tree, index)?;
        let old = match parent {
            Some(parent) => {
                let at = slot(index % u64::from(self.geometry().fan_out()));
                let old = self.pointer(parent, at)?;
                self.set_pointer(parent, at, QNX6_UNUSED_BLOCK)?;
                old
            }
            None => core::mem::replace(&mut tree.pointers[slot(index)], QNX6_UNUSED_BLOCK),
        };
        if old == QNX6_UNUSED_BLOCK {
            return Ok(());
        }
        self.free(old)
    }

    /// Frees all blocks from the block `keep` on, and the levels without a use.
    pub(super) fn cut(&mut self, tree: &mut TreeDescriptor, keep: u64) -> Result<()> {
        let fan_out = u64::from(self.geometry().fan_out());
        let mut below = span(self.geometry().fan_out(), tree.levels);
        let mut rest = keep;
        let mut level = tree.levels;
        let mut parent = None;
        // Down the path to the first block that goes.
        loop {
            let at = rest / below;
            let count = if parent.is_some() { fan_out } else { 16 };
            for index in rest.div_ceil(below)..count {
                let index = slot(index);
                let old = match parent {
                    Some(parent) => {
                        let old = self.pointer(parent, index)?;
                        if old != QNX6_UNUSED_BLOCK {
                            self.set_pointer(parent, index, QNX6_UNUSED_BLOCK)?;
                        }
                        old
                    }
                    None => core::mem::replace(&mut tree.pointers[index], QNX6_UNUSED_BLOCK),
                };
                visit_subtree(self, old, level, &mut Self::free)?;
            }
            rest %= below;
            if rest == 0 {
                break;
            }
            let at = slot(at);
            let old = match parent {
                Some(parent) => self.pointer(parent, at)?,
                None => tree.pointers[at],
            };
            if old == QNX6_UNUSED_BLOCK {
                break;
            }
            let child = self.edit(old)?;
            match parent {
                Some(parent) => self.set_pointer(parent, at, child)?,
                None => tree.pointers[at] = child,
            }
            parent = Some(child);
            below /= fan_out;
            level -= 1;
        }
        self.lower(tree, keep)
    }

    /// Takes the levels away that a tree with `count` blocks does not need.
    fn lower(&mut self, tree: &mut TreeDescriptor, count: u64) -> Result<()> {
        let fan_out = self.geometry().fan_out();
        while tree.levels > 0 && count <= capacity(fan_out, tree.levels - 1) {
            let root = tree.pointers[0];
            if root != QNX6_UNUSED_BLOCK {
                self.check(root)?;
                let mut pointers = TreeDescriptor::EMPTY.pointers;
                for (index, pointer) in pointers.iter_mut().enumerate() {
                    *pointer = self.pointer(root, index)?;
                }
                tree.pointers = pointers;
                self.free(root)?;
            }
            tree.levels -= 1;
        }
        Ok(())
    }
}
