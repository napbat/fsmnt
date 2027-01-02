//! Who uses the blocks of the deleted files now, or used them after the deletion.

use alloc::collections::BinaryHeap;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{sort_by_key, try_push, try_zeroed};

use super::journal::Journal;
use super::{Content, DeletedSpace, Lost, Source, unless_damaged};
use crate::error::Result;
use crate::ext::Ext;
use crate::io::{Read, Seek, SeekFrom};

/// The flag of a group whose bitmap is not written. All blocks for files are free.
const BLOCK_UNINIT: u16 = 2;

/// Blocks of one file that are next to each other.
struct Piece {
    start: u64,
    length: u64,
    file: usize,
}

/// The blocks of one file.
#[derive(Clone, Copy, Default)]
struct Count {
    all: u64,
    /// The ones that another file has or had.
    reused: u64,
    /// The ones that no bitmap tells about.
    unknown: u64,
}

/// Returns the state of the blocks of each file.
pub(super) fn check<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    journal: &Journal<'_>,
    lost: &[Lost],
    contents: &[Content],
) -> Result<Vec<DeletedSpace>> {
    let mut counts = Vec::new();
    counts.try_reserve_exact(lost.len())?;
    counts.resize(lost.len(), Count::default());
    let mut pieces = Vec::new();
    for (file, content) in contents.iter().enumerate() {
        let (Content::Runs(runs) | Content::Unknown(runs)) = content else {
            continue;
        };
        for run in runs {
            let (start, length) = (run.physical, u64::from(run.length));
            counts[file].all += length;
            // A block of a file is not in the journal, except with `data=journal`. So a
            // newer copy is from a directory or a map that had the block after the file.
            if let Source::Journal(copy) = lost[file].state.source {
                counts[file].reused += journal.newer(start, length, copy.order);
            }
            try_push(
                &mut pieces,
                Piece {
                    start,
                    length,
                    file,
                },
            )?;
        }
    }
    sort_by_key(&mut pieces, |piece| piece.start);
    check_bitmaps(ext, fs, &pieces, lost, &mut counts)?;
    check_order(journal, &pieces, lost, &mut counts)?;

    let mut spaces = Vec::new();
    for (count, content) in counts.iter().zip(contents) {
        let space = match content {
            Content::Unknown(_) | Content::Encrypted => DeletedSpace::Unknown,
            _ if count.reused == 0 && count.unknown != 0 => DeletedSpace::Unknown,
            _ if count.reused == 0 => DeletedSpace::Free,
            _ if count.reused >= count.all => DeletedSpace::Reused,
            _ => DeletedSpace::PartlyReused,
        };
        try_push(&mut spaces, space)?;
    }
    Ok(spaces)
}

/// Counts the blocks that are in use now.
fn check_bitmaps<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    pieces: &[Piece],
    lost: &[Lost],
    counts: &mut [Count],
) -> Result<()> {
    let mut bitmap = try_zeroed(ext.block_size as usize)?;
    let mut loaded = None;
    let mut is_known = false;
    let in_group = u64::from(ext.blocks_per_group);
    let in_cluster = u64::from(ext.blocks_per_cluster.max(1));
    for piece in pieces {
        if lost[piece.file].state.has_blocks {
            continue;
        }
        let end = piece.start + piece.length;
        let mut block = piece.start;
        while block < end {
            let offset = block - u64::from(ext.first_data_block);
            let group = offset / in_group;
            let within = offset % in_group;
            let length = (end - block).min(in_group - within);
            if loaded != Some(group) {
                is_known = read_bitmap(ext, fs, group, &mut bitmap)?;
                loaded = Some(group);
            }
            let count = &mut counts[piece.file];
            if is_known {
                count.reused += used(&bitmap, within, length, in_cluster);
            } else {
                count.unknown += length;
            }
            block += length;
        }
    }
    Ok(())
}

/// Returns whether the bitmap of the group is there.
fn read_bitmap<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    group: u64,
    bitmap: &mut [u8],
) -> Result<bool> {
    let index = usize::try_from(group).ok();
    let Some(descriptor) = index.and_then(|index| ext.group_descs.get(index)) else {
        return Ok(false);
    };
    let has_flags = ext.has_metadata_csum() || ext.has_gdt_csum();
    if has_flags && descriptor.flags & BLOCK_UNINIT != 0 {
        bitmap.fill(0);
        return Ok(true);
    }
    if descriptor.block_bitmap >= ext.blocks_count {
        return Ok(false);
    }
    let start = descriptor.block_bitmap * u64::from(ext.block_size);
    let read = fs
        .seek(SeekFrom::Start(start))
        .and_then(|_| fs.read_exact(bitmap));
    Ok(unless_damaged(read.map_err(Into::into))?.is_some())
}

/// Counts the blocks in use of a range. A bit is for a cluster.
fn used(bitmap: &[u8], start: u64, length: u64, in_cluster: u64) -> u64 {
    let is_used = |block: &u64| {
        let bit = block / in_cluster;
        let byte = usize::try_from(bit / 8).ok();
        let byte = byte.and_then(|index| bitmap.get(index));
        byte.is_none_or(|byte| byte >> (bit % 8) & 1 != 0)
    };
    (start..start + length).filter(is_used).count() as u64
}

/// Counts the blocks that another deleted file had later.
///
/// The one with the newest state has written to them last. If this is not certain, no file
/// has them for sure.
fn check_order(
    journal: &Journal<'_>,
    pieces: &[Piece],
    lost: &[Lost],
    counts: &mut [Count],
) -> Result<()> {
    let has_journal = !journal.copies().is_empty();
    let age = |file: usize| {
        let state = &lost[file].state;
        match state.source {
            Source::Journal(copy) => Some(copy.order),
            Source::Table if !has_journal => Some(state.deleted),
            Source::Table | Source::None => None,
        }
    };
    // The pieces that hold the current block, with the newest one first.
    let mut active = BinaryHeap::<(Option<u32>, u64, usize)>::new();
    let mut unknown = BinaryHeap::<core::cmp::Reverse<u64>>::new();
    let mut next = pieces.iter().peekable();
    let mut block = 0;
    loop {
        while let Some(piece) = next.next_if(|piece| piece.start <= block) {
            let end = piece.start + piece.length;
            counts[piece.file].reused += piece.length;
            active.try_reserve(1)?;
            active.push((age(piece.file), end, piece.file));
            if age(piece.file).is_none() {
                unknown.try_reserve(1)?;
                unknown.push(core::cmp::Reverse(end));
            }
        }
        while active.peek().is_some_and(|(_, end, _)| *end <= block) {
            active.pop();
        }
        while unknown.peek().is_some_and(|end| end.0 <= block) {
            unknown.pop();
        }
        let following = next.peek().map(|piece| piece.start);
        let Some((age, end, file)) = active.pop() else {
            match following {
                Some(start) => block = start,
                None => return Ok(()),
            }
            continue;
        };
        while active.peek().is_some_and(|(_, end, _)| *end <= block) {
            active.pop();
        }
        let other = active.peek();
        // The owner can only change where a piece starts or ends.
        let mut until = following.map_or(end, |start| start.min(end));
        if let Some((other_age, other_end, _)) = other
            && *other_age == age
        {
            until = until.min(*other_end);
        }
        if let Some(end) = unknown.peek() {
            until = until.min(end.0);
        }
        let is_alone = other.is_none();
        let is_newest = age.is_some()
            && unknown.is_empty()
            && other.is_none_or(|(other_age, _, _)| *other_age < age);
        if is_alone || is_newest {
            counts[file].reused -= until - block;
        }
        active.push((age, end, file));
        block = until;
    }
}
