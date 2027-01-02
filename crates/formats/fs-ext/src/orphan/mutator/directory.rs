use super::{
    CurrentDirInode, DirAppendSlot, DirRemoveSlot, Ext, ExtError, MutatorError, MutatorResult,
    Read, Seek,
};

pub(super) fn resolve_dir_logical_block<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    inode: &CurrentDirInode,
    logical_block: u32,
) -> MutatorResult<u64> {
    let physical = if inode.flags.contains(crate::inode::InodeFlags::EXTENTS_FL) {
        let extent = crate::extent::resolve_extent(
            ext,
            fs,
            inode.number,
            inode.generation,
            &inode.i_block,
            logical_block,
        )?
        .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange {
            block: u64::from(logical_block),
        }))?;
        if extent.uninitialized {
            return Err(MutatorError::Ext(ExtError::BlockOutOfRange {
                block: u64::from(logical_block),
            }));
        }
        let blocks_into =
            logical_block
                .checked_sub(extent.logical_block)
                .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange {
                    block: u64::from(logical_block),
                }))?;
        extent
            .physical_block
            .checked_add(u64::from(blocks_into))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange {
                block: extent.physical_block,
            }))?
    } else {
        crate::block_map::resolve_block_map(ext, fs, &inode.i_block, logical_block)?.ok_or(
            MutatorError::Ext(ExtError::BlockOutOfRange {
                block: u64::from(logical_block),
            }),
        )?
    };

    if physical >= ext.blocks_count {
        return Err(MutatorError::Ext(ExtError::BlockOutOfRange {
            block: physical,
        }));
    }
    Ok(physical)
}

struct RawDirEntry {
    inode: u32,
    rec_len: u16,
    name_len: usize,
    next_offset: usize,
}

/// Parses and validates the header of the directory entry at `offset`.
fn parse_dir_entry(
    block: &[u8],
    offset: usize,
    usable_end: usize,
    has_filetype: bool,
    parent_inum: u32,
) -> MutatorResult<RawDirEntry> {
    if offset + 8 > usable_end {
        return Err(invalid_dir_entry(parent_inum, offset));
    }

    let inode = u32::from_le_bytes(block[offset..offset + 4].try_into().unwrap());
    let rec_len = u16::from_le_bytes(block[offset + 4..offset + 6].try_into().unwrap());
    if rec_len < 8 || rec_len % 4 != 0 {
        return Err(invalid_dir_entry(parent_inum, offset));
    }
    let rec_len_usize = usize::from(rec_len);
    let next_offset = offset
        .checked_add(rec_len_usize)
        .ok_or(invalid_dir_entry(parent_inum, offset))?;
    if next_offset > usable_end {
        return Err(invalid_dir_entry(parent_inum, offset));
    }

    let name_len = if has_filetype {
        usize::from(block[offset + 6])
    } else {
        usize::from(u16::from_le_bytes(
            block[offset + 6..offset + 8].try_into().unwrap(),
        ))
    };
    if name_len > rec_len_usize - 8 {
        return Err(invalid_dir_entry(parent_inum, offset));
    }

    Ok(RawDirEntry {
        inode,
        rec_len,
        name_len,
        next_offset,
    })
}

pub(super) fn find_dir_append_slot(
    block: &[u8],
    has_filetype: bool,
    parent_inum: u32,
    required_len: usize,
) -> MutatorResult<Option<DirAppendSlot>> {
    let usable_end = directory_entry_region_end(block);
    let mut offset = 0usize;
    let mut found = None;

    while offset < usable_end {
        let RawDirEntry {
            inode,
            rec_len,
            name_len,
            next_offset,
        } = parse_dir_entry(block, offset, usable_end, has_filetype, parent_inum)?;

        // An unused entry gives all its bytes, and another one its slack.
        let used = if inode == 0 {
            0
        } else {
            aligned_dir_entry_len(name_len).ok_or(invalid_dir_entry(parent_inum, offset))?
        };
        let slack = usize::from(rec_len)
            .checked_sub(used)
            .ok_or(invalid_dir_entry(parent_inum, offset))?;
        // The rest of the block must be valid too.
        if found.is_none() && slack >= required_len {
            let to_u16 =
                |length| u16::try_from(length).map_err(|_| invalid_dir_entry(parent_inum, offset));
            found = Some(DirAppendSlot {
                donor: if used == 0 {
                    None
                } else {
                    Some((offset, to_u16(used)?))
                },
                new_entry_offset: offset + used,
                new_entry_rec_len: to_u16(slack)?,
            });
        }

        offset = next_offset;
    }
    Ok(found)
}

/// Finds the entry with the name `name`. Returns its offset and its inode.
pub(crate) fn find_dir_entry(
    block: &[u8],
    has_filetype: bool,
    parent_inum: u32,
    name: &[u8],
) -> MutatorResult<Option<(usize, u32)>> {
    let usable_end = directory_entry_region_end(block);
    let mut offset = 0;
    while offset < usable_end {
        let entry = parse_dir_entry(block, offset, usable_end, has_filetype, parent_inum)?;
        if entry.inode != 0 && &block[offset + 8..offset + 8 + entry.name_len] == name {
            return Ok(Some((offset, entry.inode)));
        }
        offset = entry.next_offset;
    }
    Ok(None)
}

/// The fields of a directory entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirEntryBytes<'a> {
    pub(crate) inode: u32,
    pub(crate) name: &'a [u8],
    pub(crate) file_type: u8,
}

/// Writes one directory entry at `offset`, and zeros up to its end.
///
/// With the `filetype` feature, byte 6 is the length of the name and byte 7 the
/// file type. Without it, the length has both bytes.
pub(crate) fn write_dir_entry_at(
    block: &mut [u8],
    offset: usize,
    entry: DirEntryBytes<'_>,
    rec_len: u16,
    has_filetype: bool,
) {
    let bytes = &mut block[offset..offset + usize::from(rec_len)];
    bytes.fill(0);
    bytes[..4].copy_from_slice(&entry.inode.to_le_bytes());
    bytes[4..6].copy_from_slice(&rec_len.to_le_bytes());
    let name_len = u8::try_from(entry.name.len())
        .expect("ext directory entry names contain at most 255 bytes");
    bytes[6] = name_len;
    if has_filetype {
        bytes[7] = entry.file_type;
    }
    bytes[8..8 + entry.name.len()].copy_from_slice(entry.name);
}

/// Writes the entry with the checksum at the end of a directory block. A
/// volume without checksums has no such entry.
pub(crate) fn stamp_dir_tail(seed: Option<u32>, inode: u32, generation: u32, block: &mut [u8]) {
    if seed.is_none() {
        return;
    }
    let tail = block.len() - DIR_TAIL_SIZE;
    block[tail..].fill(0);
    block[tail + 4] = 12;
    block[tail + 7] = 0xDE;
    refresh_dir_tail_checksum(seed, inode, generation, block);
}

/// Size of the entry with the checksum (`ext4_dir_entry_tail`).
pub(crate) const DIR_TAIL_SIZE: usize = 12;

pub(super) fn apply_dir_append_slot(
    block: &mut [u8],
    slot: DirAppendSlot,
    child_inum: u32,
    name: &[u8],
    file_type: u8,
    has_filetype: bool,
    parent_inum: u32,
) -> MutatorResult<()> {
    let new_entry_end = slot.new_entry_offset + usize::from(slot.new_entry_rec_len);
    let name_end = slot.new_entry_offset + 8 + name.len();
    if new_entry_end > block.len() || name_end > new_entry_end || name.len() > 255 {
        return Err(invalid_dir_entry(parent_inum, slot.new_entry_offset));
    }

    if let Some((donor, length)) = slot.donor {
        block[donor + 4..donor + 6].copy_from_slice(&length.to_le_bytes());
    }
    let entry = DirEntryBytes {
        inode: child_inum,
        name,
        file_type,
    };
    write_dir_entry_at(
        block,
        slot.new_entry_offset,
        entry,
        slot.new_entry_rec_len,
        has_filetype,
    );
    Ok(())
}

pub(super) fn find_dir_remove_slot(
    block: &[u8],
    has_filetype: bool,
    parent_inum: u32,
    child_inum: u32,
    name: &[u8],
) -> MutatorResult<Option<DirRemoveSlot>> {
    let usable_end = directory_entry_region_end(block);
    let mut offset = 0usize;
    let mut prev: Option<(usize, u16)> = None;

    while offset < usable_end {
        let RawDirEntry {
            inode,
            rec_len,
            name_len,
            next_offset,
        } = parse_dir_entry(block, offset, usable_end, has_filetype, parent_inum)?;
        let name_end = offset + 8 + name_len;
        if inode == child_inum && &block[offset + 8..name_end] == name {
            let Some((prev_offset, _)) = prev else {
                if offset == 0 {
                    return Ok(Some(DirRemoveSlot::ClearCurrentInode {
                        current_offset: offset,
                    }));
                }
                return Err(invalid_dir_entry(parent_inum, offset));
            };
            return Ok(Some(DirRemoveSlot::MergeIntoPrev {
                prev_offset,
                current_offset: offset,
                current_rec_len: rec_len,
            }));
        }

        prev = Some((offset, rec_len));
        offset = next_offset;
    }

    Ok(None)
}

pub(super) fn apply_dir_remove_slot(
    block: &mut [u8],
    slot: DirRemoveSlot,
    parent_inum: u32,
) -> MutatorResult<()> {
    match slot {
        DirRemoveSlot::MergeIntoPrev {
            prev_offset,
            current_offset,
            current_rec_len,
        } => {
            if prev_offset + 6 > block.len()
                || current_offset + usize::from(current_rec_len) > block.len()
            {
                return Err(invalid_dir_entry(parent_inum, prev_offset));
            }
            let prev_rec_len =
                u16::from_le_bytes(block[prev_offset + 4..prev_offset + 6].try_into().unwrap());
            if prev_rec_len < 8
                || prev_rec_len % 4 != 0
                || prev_offset + usize::from(prev_rec_len) != current_offset
            {
                return Err(invalid_dir_entry(parent_inum, prev_offset));
            }
            let merged_prev_rec_len = prev_rec_len
                .checked_add(current_rec_len)
                .ok_or(invalid_dir_entry(parent_inum, prev_offset))?;
            block[prev_offset + 4..prev_offset + 6]
                .copy_from_slice(&merged_prev_rec_len.to_le_bytes());
        }
        DirRemoveSlot::ClearCurrentInode { current_offset } => {
            if current_offset + 4 > block.len() {
                return Err(invalid_dir_entry(parent_inum, current_offset));
            }
            block[current_offset..current_offset + 4].copy_from_slice(&0u32.to_le_bytes());
        }
    }
    Ok(())
}

pub(super) fn validate_dir_tail_checksum(
    seed: Option<u32>,
    parent_inum: u32,
    parent_generation: u32,
    block: &[u8],
) -> MutatorResult<()> {
    let Some(seed) = seed else {
        return Ok(());
    };
    let Some(tail_offset) = directory_tail_offset(block) else {
        return Ok(());
    };

    if crate::checksum::verify_dir_block(seed, parent_inum, parent_generation, block)
        == crate::checksum::ChecksumState::Invalid
    {
        return Err(invalid_dir_entry(parent_inum, tail_offset));
    }
    Ok(())
}

pub(super) fn refresh_dir_tail_checksum(
    seed: Option<u32>,
    parent_inum: u32,
    parent_generation: u32,
    block: &mut [u8],
) {
    let Some(seed) = seed else {
        return;
    };
    let Some(tail_offset) = directory_tail_offset(block) else {
        return;
    };

    let crc = crate::checksum::crc32c_update(seed, &parent_inum.to_le_bytes());
    let crc = crate::checksum::crc32c_update(crc, &parent_generation.to_le_bytes());
    let crc = crate::checksum::crc32c_update(crc, &block[..tail_offset]);
    block[tail_offset + 8..tail_offset + 12].copy_from_slice(&crc.to_le_bytes());
}

pub(crate) fn aligned_dir_entry_len(name_len: usize) -> Option<usize> {
    8usize
        .checked_add(name_len)
        .and_then(|len| len.checked_add(3))
        .map(|len| len & !3)
}

pub(crate) fn directory_entry_region_end(block: &[u8]) -> usize {
    directory_tail_offset(block).unwrap_or(block.len())
}

pub(super) fn directory_tail_offset(block: &[u8]) -> Option<usize> {
    if block.len() >= 12 {
        let tail_offset = block.len() - 12;
        let tail = &block[tail_offset..];
        let inode = u32::from_le_bytes(tail[0..4].try_into().unwrap());
        let rec_len = u16::from_le_bytes(tail[4..6].try_into().unwrap());
        if inode == 0 && rec_len == 12 && tail[6] == 0 && tail[7] == 0xDE {
            return Some(tail_offset);
        }
    }
    None
}

pub(super) fn invalid_dir_entry(parent_inum: u32, offset: usize) -> MutatorError {
    MutatorError::Ext(ExtError::InvalidDirectoryEntry {
        inode: parent_inum,
        offset: offset as u64,
    })
}
