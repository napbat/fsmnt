//! Changes to the block map of a file without extents.

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_to_vec, try_zeroed};

use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::io::{Read, Seek, SeekFrom};
use crate::orphan::{MappedRun, Mutator, MutatorError};

const DIRECT: u32 = 12;
/// A block map has pointers of 32 bits.
pub(crate) const POINTER_LIMIT: u64 = 1 << 32;

/// The way from the inode to the pointer of a logical block.
#[derive(Clone, Copy, Debug)]
struct Place {
    /// Index of the pointer in the inode.
    root: usize,
    /// Number of pointer blocks on the way.
    levels: usize,
    /// Index in each pointer block, the one next to the inode first.
    indexes: [u32; 3],
}

impl Place {
    /// Finds a logical block. Returns `None` if the map cannot hold it.
    fn of(logical: u32, per_block: u32) -> Option<Self> {
        if logical < DIRECT {
            return Some(Self {
                root: logical as usize,
                levels: 0,
                indexes: [0; 3],
            });
        }
        let per_block = u64::from(per_block);
        let mut rest = u64::from(logical - DIRECT);
        let mut span = per_block;
        for levels in 1..=3 {
            if rest < span {
                let mut indexes = [0; 3];
                let mut left = rest;
                for index in indexes[..levels].iter_mut().rev() {
                    *index = u32::try_from(left % per_block).ok()?;
                    left /= per_block;
                }
                return Some(Self {
                    root: 11 + levels,
                    levels,
                    indexes,
                });
            }
            rest -= span;
            span *= per_block;
        }
        None
    }
}

/// Returns the number of blocks that a block map can hold.
pub(crate) fn capacity(block_size: u32) -> u64 {
    let per_block = u64::from(block_size / 4);
    u64::from(DIRECT) + per_block + per_block.pow(2) + per_block.pow(3)
}

fn read_pointers<T: Read + Seek>(ext: &Ext, fs: &mut T, block: u64) -> Result<alloc::vec::Vec<u8>> {
    let mut bytes = try_zeroed(ext.block_size as usize)?;
    fs.seek(SeekFrom::Start(block * u64::from(ext.block_size)))?;
    fs.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Reads the pointer `index`. Zero is a hole.
fn pointer(ext: &Ext, bytes: &[u8], index: u32) -> Result<u64> {
    let block = u64::from(le_u32(bytes, index as usize * 4));
    if block >= ext.blocks_count {
        return Err(ExtError::BlockOutOfRange { block });
    }
    Ok(block)
}

/// Finds the blocks from `logical` that are next to each other, or the hole
/// there.
pub(crate) fn lookup<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    i_block: &[u8; 60],
    logical: u32,
) -> Result<MappedRun> {
    let per_block = ext.block_size / 4;
    let place = Place::of(logical, per_block).ok_or(ExtError::FileTooLarge)?;
    let mut bytes = alloc::vec::Vec::new();
    let mut index = u32::try_from(place.root).map_err(|_| ExtError::FileTooLarge)?;
    let mut block = pointer(ext, i_block, index)?;
    for (level, &next) in place.indexes[..place.levels].iter().enumerate() {
        if block == 0 {
            // The hole covers the rest of the missing pointer block.
            let mut blocks = 1_u64;
            let mut before = 0;
            for &index in &place.indexes[level..place.levels] {
                blocks *= u64::from(per_block);
                before = before * u64::from(per_block) + u64::from(index);
            }
            let len = u32::try_from(blocks - before).unwrap_or(u32::MAX);
            return Ok(MappedRun::Hole { len });
        }
        bytes = read_pointers(ext, fs, block)?;
        index = next;
        block = pointer(ext, &bytes, index)?;
    }
    let (pointers, end) = if place.levels == 0 {
        (&i_block[..], DIRECT)
    } else {
        (&bytes[..], per_block)
    };
    let mut len = 1;
    while index + len < end {
        let expected = if block == 0 {
            0
        } else {
            block + u64::from(len)
        };
        if pointer(ext, pointers, index + len)? != expected {
            break;
        }
        len += 1;
    }
    Ok(if block == 0 {
        MappedRun::Hole { len }
    } else {
        MappedRun::Mapped {
            physical: block,
            len,
            unwritten: false,
        }
    })
}

/// Maps `count` blocks from `logical` to the blocks from `physical`. They must
/// be a hole.
pub(crate) fn insert<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    mutator: &mut Mutator<'_>,
    inode: u32,
    (logical, physical, count): (u32, u64, u32),
) -> core::result::Result<(), MutatorError> {
    let damaged = || {
        MutatorError::Ext(ExtError::InvalidIndirectBlock {
            inode,
            reason: "a pointer to a new block is not empty",
        })
    };
    let per_block = ext.block_size / 4;
    let mut done = 0;
    while done < count {
        let place = Place::of(logical + done, per_block).ok_or(ExtError::FileTooLarge)?;
        // The pointer block that has the pointer, or `None` for the inode.
        let mut holder = None;
        let mut index = place.root;
        for &next in &place.indexes[..place.levels] {
            let bytes = match holder {
                None => {
                    let bytes = mutator.current_inode_bytes(fs, inode)?;
                    try_to_vec(&bytes[0x28..0x64])?.into_boxed_slice()
                }
                Some(block) => mutator.current_block_bytes(fs, block)?.0,
            };
            let mut block = pointer(ext, &bytes, u32::try_from(index).map_err(|_| damaged())?)?;
            if block == 0 {
                let goal = physical + u64::from(done);
                (block, _) = mutator.allocate_run(fs, goal, 1, POINTER_LIMIT)?;
                mutator.new_indirect_block(block)?;
                set_pointers(fs, mutator, inode, holder, index, &[block], damaged)?;
            }
            holder = Some(block);
            index = next as usize;
        }
        let end = if place.levels == 0 { DIRECT } else { per_block } as usize;
        let part = (end - index).min((count - done) as usize);
        let first = physical + u64::from(done);
        let blocks = first..first + part as u64;
        let mut position = index;
        // One change of the block for all its pointers.
        change_holder(fs, mutator, inode, holder, |bytes| {
            for block in blocks {
                let pointer = &mut bytes[position * 4..position * 4 + 4];
                if *pointer != [0; 4] {
                    return Err(damaged());
                }
                let block = u32::try_from(block).map_err(|_| ExtError::DiskFull)?;
                pointer.copy_from_slice(&block.to_le_bytes());
                position += 1;
            }
            Ok(())
        })?;
        done += u32::try_from(part).map_err(|_| damaged())?;
    }
    Ok(())
}

fn set_pointers<T: Read + Seek>(
    fs: &mut T,
    mutator: &mut Mutator<'_>,
    inode: u32,
    holder: Option<u64>,
    index: usize,
    blocks: &[u64],
    damaged: impl Fn() -> MutatorError,
) -> core::result::Result<(), MutatorError> {
    change_holder(fs, mutator, inode, holder, |bytes| {
        for (bytes, &block) in bytes[index * 4..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(blocks)
        {
            *bytes = u32::try_from(block).map_err(|_| damaged())?.to_le_bytes();
        }
        Ok(())
    })
}

/// Changes the pointers in a pointer block or in the inode.
fn change_holder<T: Read + Seek>(
    fs: &mut T,
    mutator: &mut Mutator<'_>,
    inode: u32,
    holder: Option<u64>,
    change: impl FnOnce(&mut [u8]) -> core::result::Result<(), MutatorError>,
) -> core::result::Result<(), MutatorError> {
    match holder {
        Some(block) => mutator.patch_indirect_block(fs, block, change),
        None => mutator.patch_inode_scratch(fs, inode, |bytes| change(&mut bytes[0x28..0x64])),
    }
}

/// Returns the end of the last mapped block, or zero for an empty map.
pub(crate) fn mapped_end<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    inode: u32,
    i_block: &[u8; 60],
) -> Result<u64> {
    let per_block = u64::from(ext.block_size / 4);
    // A damaged map can lead to one pointer block again and again.
    let mut budget = ext.blocks_count;
    for levels in (1..=3_u32).rev() {
        let root = pointer(ext, i_block, 11 + levels)?;
        if root == 0 {
            continue;
        }
        let before: u64 = (1..levels).map(|level| per_block.pow(level)).sum();
        if let Some(end) = end_below(ext, fs, inode, root, levels, &mut budget)? {
            return Ok(u64::from(DIRECT) + before + end);
        }
    }
    for index in (0..DIRECT).rev() {
        if pointer(ext, i_block, index)? != 0 {
            return Ok(u64::from(index) + 1);
        }
    }
    Ok(0)
}

/// Returns the end of the last block below a pointer block. `levels` is at most
/// 3, so the recursion is short.
fn end_below<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    inode: u32,
    block: u64,
    levels: u32,
    budget: &mut u64,
) -> Result<Option<u64>> {
    *budget = budget
        .checked_sub(1)
        .ok_or(ExtError::InvalidIndirectBlock {
            inode,
            reason: "the map has more blocks than the volume",
        })?;
    let bytes = read_pointers(ext, fs, block)?;
    let per_block = ext.block_size / 4;
    for index in (0..per_block).rev() {
        let child = pointer(ext, &bytes, index)?;
        if child == 0 {
            continue;
        }
        if levels == 1 {
            return Ok(Some(u64::from(index) + 1));
        }
        if let Some(end) = end_below(ext, fs, inode, child, levels - 1, budget)? {
            return Ok(Some(
                u64::from(index) * u64::from(per_block).pow(levels - 1) + end,
            ));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::Place;

    #[test]
    fn a_place_has_the_indexes_of_each_level() {
        let place = |logical| {
            let place = Place::of(logical, 256).expect("a block that the map can hold");
            (place.root, place.indexes[..place.levels].to_vec())
        };
        assert_eq!(place(11), (11, vec![]));
        assert_eq!(place(12), (12, vec![0]));
        assert_eq!(place(12 + 255), (12, vec![255]));
        assert_eq!(place(12 + 256), (13, vec![0, 0]));
        assert_eq!(place(12 + 256 + 65_536), (14, vec![0, 0, 0]));
        assert_eq!(place(12 + 256 + 65_536 + 65_536 + 257), (14, vec![1, 1, 1]));
        assert!(Place::of(12 + 256 + 65_536 + (1 << 24), 256).is_none());
    }
}
