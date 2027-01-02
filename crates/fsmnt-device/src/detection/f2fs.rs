//! The detection of an F2FS volume through its second superblock.

use fsmnt_parser_core::boot_sector::f2fs::{
    CHECKPOINT_PROBE_SIZE, SECOND_SUPERBLOCK_OFFSETS, SUPERBLOCK_PROBE_SIZE, checkpoint_offsets,
    is_checkpoint, is_second_superblock, volume_size,
};
use fsmnt_parser_core::io::{self, ReadAt};

use super::{add, prefix_at};

/// Returns the size of the F2FS volume that starts at `offset`, if its second
/// superblock is there.
///
/// The second superblock is one block after the first one. So the first superblock of
/// a volume that starts one block after `offset` is at the same place. The function
/// also needs a checkpoint at the distance that the superblock states, which only the
/// true start has.
///
/// # Errors
///
/// Returns an error when a required read fails.
pub fn f2fs_size_from_second_superblock(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
) -> io::Result<Option<u64>> {
    for relative in SECOND_SUPERBLOCK_OFFSETS {
        let superblock = prefix_at(source, add(offset, relative)?, SUPERBLOCK_PROBE_SIZE)?;
        if !is_second_superblock(&superblock, relative) {
            continue;
        }
        for checkpoint in checkpoint_offsets(&superblock).into_iter().flatten() {
            let block = prefix_at(source, add(offset, checkpoint)?, CHECKPOINT_PROBE_SIZE)?;
            if is_checkpoint(&block, &superblock) {
                return Ok(volume_size(&superblock));
            }
        }
    }
    Ok(None)
}
