//! Where the content of a deleted file was.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{sort_by_key, try_push, try_zeroed};
use zerocopy::FromBytes;

use super::journal::Journal;
use super::unless_damaged;
use crate::checksum::{ChecksumState, verify_extent_block};
use crate::error::Result;
use crate::ext::Ext;
use crate::extent::{RawExtent, decode_extent, parse_header};
use crate::file::Mapping;
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek, SeekFrom};

/// Blocks of a file that are next to each other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Run {
    /// The first block in the file, and on the volume.
    pub(crate) logical: u32,
    pub(crate) physical: u64,
    pub(crate) length: u32,
    /// Whether nobody wrote the blocks. They read as zeros.
    pub(crate) is_unwritten: bool,
}

/// The deepest extent tree of the kernel, and the most levels of indirect blocks.
const MAX_DEPTH: u16 = 5;

/// Reads the blocks that lead to the content, at the time of one transaction.
pub(super) struct Mapper<'a, 'e, T> {
    pub(super) ext: &'e Ext,
    pub(super) fs: &'a mut T,
    pub(super) journal: &'a mut Journal<'e>,
    /// How many runs and blocks with runs all files may still have. No block belongs to
    /// many files, so only a hostile volume reaches the end.
    pub(super) budget: u64,
}

/// What is known about the blocks of a file.
pub(super) enum Runs {
    Complete(Vec<Run>),
    /// The blocks with the map are not all there. These are the other ones.
    Partial(Vec<Run>),
}

/// The map of one file.
struct Map {
    runs: Vec<Run>,
    /// All blocks, with the ones that hold the map.
    blocks: u64,
    /// The blocks that the file can have.
    limit: u64,
    /// The newest transaction whose copies count. Without it, only the volume counts.
    order: Option<u32>,
}

impl<T: Read + Seek> Mapper<'_, '_, T> {
    /// Returns the runs of an inode as it was in the transaction `order`.
    ///
    /// Something must prove that the blocks with the map are still the old ones. So the
    /// number of blocks must be the one that the inode states.
    pub(super) fn runs(&mut self, inode: &ExtInode<'_>, order: u32) -> Result<Runs> {
        self.runs_at(inode, Some(order))
    }

    /// Returns the runs of an inode that is in use.
    pub(super) fn current_runs(&mut self, inode: &ExtInode<'_>) -> Result<Vec<Run>> {
        let (Runs::Complete(runs) | Runs::Partial(runs)) = self.runs_at(inode, None)?;
        Ok(runs)
    }

    fn runs_at(&mut self, inode: &ExtInode<'_>, order: Option<u32>) -> Result<Runs> {
        let Some(bytes) = inode.allocated_bytes() else {
            return Ok(Runs::Partial(Vec::new()));
        };
        let xattr = u64::from(inode.xattr_block_number() != 0);
        let mut map = Map {
            runs: Vec::new(),
            blocks: xattr,
            limit: (bytes / u64::from(self.ext.block_size)).min(self.ext.blocks_count),
            order,
        };
        let mapping = inode.mapping();
        let is_mapped = if mapping.flags.contains(InodeFlags::EXTENTS_FL) {
            self.extents(&mapping, &mapping.i_block, None, &mut map)?
        } else {
            self.block_map(&mapping.i_block, &mut map)?
        };
        // With clusters, the count has whole clusters, which files can share.
        let is_complete = self.ext.has_bigalloc() || map.blocks == map.limit;
        if !is_mapped || !is_complete {
            return Ok(Runs::Partial(map.runs));
        }
        sort_by_key(&mut map.runs, |run| run.logical);
        let is_overlapping = map.runs.windows(2).any(|runs| {
            u64::from(runs[0].logical) + u64::from(runs[0].length) > u64::from(runs[1].logical)
        });
        Ok(if is_overlapping {
            Runs::Partial(map.runs)
        } else {
            Runs::Complete(map.runs)
        })
    }

    /// Reads a block that is a part of the map.
    fn node(&mut self, block: u64, map: &mut Map) -> Result<Option<Vec<u8>>> {
        map.blocks += 1;
        if block >= self.ext.blocks_count || map.blocks > map.limit || self.budget == 0 {
            return Ok(None);
        }
        self.budget -= 1;
        let mut node = try_zeroed(self.ext.block_size as usize)?;
        let copy = map
            .order
            .and_then(|order| self.journal.copy_at(block, order));
        if let Some(copy) = copy {
            let is_read = self.journal.read_copy(self.fs, copy, &mut node)?;
            return Ok(is_read.then_some(node));
        }
        let start = block * u64::from(self.ext.block_size);
        let read = self
            .fs
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.fs.read_exact(&mut node));
        Ok(unless_damaged(read.map_err(Into::into))?.map(|()| node))
    }

    fn add(&mut self, run: Run, map: &mut Map) -> Result<bool> {
        let end = run.physical.checked_add(u64::from(run.length));
        let is_valid = end.is_some_and(|end| end <= self.ext.blocks_count)
            && run.physical > u64::from(self.ext.first_data_block)
            && run.logical.checked_add(run.length).is_some();
        map.blocks += u64::from(run.length);
        if !is_valid || (!self.ext.has_bigalloc() && map.blocks > map.limit) {
            return Ok(false);
        }
        if let Some(last) = map.runs.last_mut()
            && last.logical + last.length == run.logical
            && last.physical + u64::from(last.length) == run.physical
            && last.is_unwritten == run.is_unwritten
        {
            last.length += run.length;
            return Ok(true);
        }
        if self.budget == 0 {
            return Ok(false);
        }
        self.budget -= 1;
        try_push(&mut map.runs, run)?;
        Ok(true)
    }

    /// Adds the extents of a node. `parent` is the depth of the node above it.
    fn extents(
        &mut self,
        mapping: &Mapping,
        node: &[u8],
        parent: Option<u16>,
        map: &mut Map,
    ) -> Result<bool> {
        let Ok(header) = parse_header(node, mapping.inode_number) else {
            return Ok(false);
        };
        let depth = header.eh_depth.get();
        let is_child = parent.is_none_or(|parent| depth.checked_add(1) == Some(parent));
        let count = usize::from(header.eh_entries.get());
        let Some(entries) = node[12..].get(..count * 12) else {
            return Ok(false);
        };
        if !is_child || depth > MAX_DEPTH {
            return Ok(false);
        }
        for entry in entries.as_chunks::<12>().0 {
            if depth == 0 {
                let extent =
                    decode_extent(RawExtent::ref_from_bytes(entry).expect("an entry has 12 bytes"));
                let run = Run {
                    logical: extent.logical_block,
                    physical: extent.physical_block,
                    length: extent.len,
                    is_unwritten: extent.uninitialized,
                };
                if extent.len == 0 || !self.add(run, map)? {
                    return Ok(false);
                }
                continue;
            }
            let child = u64::from(le_u32(entry, 4)) | u64::from(le_u16(entry, 8)) << 32;
            let Some(node) = self.node(child, map)? else {
                return Ok(false);
            };
            let (number, generation) = (mapping.inode_number, mapping.generation);
            let is_valid = self.ext.checksum_seed.is_none_or(|seed| {
                verify_extent_block(seed, number, generation, &node) == ChecksumState::Valid
            });
            if !is_valid || !self.extents(mapping, &node, Some(depth), map)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn block_map(&mut self, i_block: &[u8; 60], map: &mut Map) -> Result<bool> {
        let mut logical = 0;
        for (index, pointer) in i_block.as_chunks::<4>().0.iter().enumerate() {
            let levels = u32::try_from(index.saturating_sub(11)).expect("at most 3");
            if !self.pointer(u32::from_le_bytes(*pointer), levels, &mut logical, map)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Adds the blocks of one pointer, with `levels` blocks of pointers before the data.
    fn pointer(
        &mut self,
        pointer: u32,
        levels: u32,
        logical: &mut u64,
        map: &mut Map,
    ) -> Result<bool> {
        let covered = u64::from(self.ext.block_size / 4).pow(levels);
        if pointer == 0 {
            *logical += covered;
            return Ok(true);
        }
        if levels == 0 {
            let Ok(first) = u32::try_from(*logical) else {
                return Ok(false);
            };
            *logical += 1;
            let run = Run {
                logical: first,
                physical: pointer.into(),
                length: 1,
                is_unwritten: false,
            };
            return self.add(run, map);
        }
        let Some(node) = self.node(pointer.into(), map)? else {
            return Ok(false);
        };
        for pointer in node.as_chunks::<4>().0 {
            if !self.pointer(u32::from_le_bytes(*pointer), levels - 1, logical, map)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Fills `buffer` from the byte `offset` of a file. The caller checks its length.
pub(crate) fn read_runs<T: Read + Seek>(
    runs: &[Run],
    block_size: u32,
    fs: &mut T,
    mut offset: u64,
    mut buffer: &mut [u8],
) -> Result<()> {
    let block_size = u64::from(block_size);
    let bounds = |run: &Run| {
        let start = u64::from(run.logical) * block_size;
        (start, start + u64::from(run.length) * block_size)
    };
    while !buffer.is_empty() {
        let index = runs.partition_point(|run| bounds(run).1 <= offset);
        let run = runs.get(index);
        let (start, end) = run.map_or((u64::MAX, u64::MAX), bounds);
        let place = run.filter(|run| start <= offset && !run.is_unwritten);
        let rest = if start <= offset { end } else { start } - offset;
        let length = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
        let (part, after) = buffer.split_at_mut(length);
        if let Some(run) = place {
            fs.seek(SeekFrom::Start(run.physical * block_size + offset - start))?;
            fs.read_exact(part)?;
        } else {
            part.fill(0);
        }
        buffer = after;
        offset += length as u64;
    }
    Ok(())
}
