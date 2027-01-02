//! The blocks of a file, with extents or with a block map.

use crate::block_map::edit;
use crate::error::ExtError;
use crate::ext::Ext;
use crate::inode::InodeFlags;
use crate::io::{Read, Seek};
use crate::journal::fast_commit::extents::{ExtentSurgeon, ExtentSurgeryOutcome, RawExtent};
use crate::orphan::mutator::{Mutator, MutatorResult};
use crate::orphan::truncate::cut_block_map;

/// The largest extent that holds data.
pub(crate) const MAX_RUN: u32 = 32768;

/// What a file has at a logical block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MappedRun {
    /// Blocks that are next to each other on the volume.
    Mapped {
        physical: u64,
        len: u32,
        /// The blocks read as zeros.
        unwritten: bool,
    },
    Hole {
        len: u32,
    },
}

/// The first block number that a file with these flags cannot use.
pub(crate) fn block_limit(flags: InodeFlags) -> u64 {
    if flags.contains(InodeFlags::EXTENTS_FL) {
        1 << 48
    } else {
        edit::POINTER_LIMIT
    }
}

/// Finds the blocks of `inode` from `logical`.
pub(crate) fn find_run<'ext, T: Read + Seek>(
    ext: &'ext Ext,
    fs: &mut T,
    mutator: &mut Mutator<'ext>,
    inode: u32,
    logical: u32,
) -> MutatorResult<MappedRun> {
    let bytes = mutator.current_inode_bytes(fs, inode)?;
    let parsed = ext.parse_inode(inode, &bytes)?;
    if parsed.flags().contains(InodeFlags::EXTENTS_FL) {
        Ok(ExtentSurgeon::new(ext, fs, mutator).lookup(inode, logical)?)
    } else {
        let mut view = mutator.view(fs);
        Ok(edit::lookup(ext, &mut view, &parsed.i_block(), logical)?)
    }
}

/// Maps a hole or unwritten blocks of `inode` to blocks with data. The run has
/// the logical block, the block on the volume and the count.
pub(crate) fn map_run<'ext, T: Read + Seek>(
    ext: &'ext Ext,
    fs: &mut T,
    mutator: &mut Mutator<'ext>,
    inode: u32,
    (logical, physical, count): (u32, u64, u32),
) -> MutatorResult<()> {
    let flags = mutator.current_dir_inode(fs, inode)?.flags();
    if !flags.contains(InodeFlags::EXTENTS_FL) {
        return edit::insert(ext, fs, mutator, inode, (logical, physical, count));
    }
    let extent = RawExtent {
        ee_block: logical,
        ee_len: u16::try_from(count).map_err(|_| ExtError::FileTooLarge)?,
        ee_pblk: physical,
        unwritten: false,
    };
    match ExtentSurgeon::new(ext, fs, mutator).add_range(inode, extent)? {
        ExtentSurgeryOutcome::Applied => Ok(()),
        ExtentSurgeryOutcome::RequiresMetadataAllocation => Err(ExtError::FileTooLarge.into()),
        _ => Err(ExtError::InvalidExtentHeader { inode }.into()),
    }
}

/// Frees blocks from the end of a file, down to the logical block `keep`.
///
/// It looks at the last `limit` logical blocks only, and returns whether blocks
/// after `keep` are left.
pub(crate) fn cut<'ext, T: Read + Seek>(
    ext: &'ext Ext,
    fs: &mut T,
    mutator: &mut Mutator<'ext>,
    inode: u32,
    keep: u64,
    limit: u32,
) -> MutatorResult<bool> {
    let bytes = mutator.current_inode_bytes(fs, inode)?;
    let parsed = ext.parse_inode(inode, &bytes)?;
    let i_block = parsed.i_block();
    let has_extents = parsed.flags().contains(InodeFlags::EXTENTS_FL);
    let end = if has_extents {
        ExtentSurgeon::new(ext, fs, mutator).mapped_end(inode)?
    } else {
        edit::mapped_end(ext, &mut mutator.view(fs), inode, &i_block)?
    };
    if end <= keep {
        return Ok(false);
    }
    let from = keep.max(end.saturating_sub(u64::from(limit.max(1))));
    if has_extents {
        let start = u32::try_from(from).map_err(|_| ExtError::InvalidExtentHeader { inode })?;
        match ExtentSurgeon::new(ext, fs, mutator).del_range(inode, start, u32::MAX - 1)? {
            ExtentSurgeryOutcome::Applied | ExtentSurgeryOutcome::AppliedNeedsShrink { .. } => {}
            _ => return Err(ExtError::InvalidExtentHeader { inode }.into()),
        }
    } else {
        let cut = cut_block_map(ext, fs, mutator, inode, &i_block, from, false)?;
        mutator.patch_inode_scratch(fs, inode, |bytes| {
            bytes[0x28..0x64].copy_from_slice(&cut.new_i_block);
            Ok(())
        })?;
    }
    Ok(from > keep)
}
