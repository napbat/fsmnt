//! The superblock of the formats 1.0, 1.1 and 1.2. It is little-endian.

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_collect, try_lossy_string};

use super::{Candidate, Layout, Level, Member, Role, SUPERBLOCK, Version, checksum, has_magic};
use crate::Result;

const HEADER: usize = 256;
const CHECKSUM: usize = 216;
/// The roles that fit after the header.
const MAX_ROLES: usize = (SUPERBLOCK - HEADER) / 2;

const RECOVERY_OFFSET: u32 = 1 << 1;
const RESHAPE_ACTIVE: u32 = 1 << 2;
pub(super) const BAD_BLOCKS: u32 = 1 << 3;
pub(super) const REPLACEMENT: u32 = 1 << 4;
pub(super) const JOURNAL: u32 = 1 << 9;
const RAID0_LAYOUT: u32 = 1 << 12;
/// The features that are known, together with those above: a bitmap, the
/// direction and the new offset of a reshape, the bitmap of a recovery, a
/// cluster, and two forms of a partial parity log.
pub(super) const KNOWN_FEATURES: u32 = (1 << 13) - 1;

pub(super) fn parse(candidate: &Candidate<'_>, version: Version) -> Result<Option<Member>> {
    let bytes = candidate.bytes;
    // The end of a partition can also be the end of its disk. The offset tells
    // which one the superblock belongs to.
    if !has_magic(bytes) || le_u32(bytes, 4) != 1 || le_u64(bytes, 144) != candidate.start {
        return Ok(None);
    }
    let role_count = usize::try_from(le_u32(bytes, 220))
        .ok()
        .filter(|count| *count <= MAX_ROLES)
        .ok_or(candidate.field("max_dev"))?;
    let end = HEADER + role_count * 2;
    let (stored, actual) = (le_u32(bytes, CHECKSUM), sum(&bytes[..end]));
    if !is_checksum(actual, stored) {
        return Err(candidate.checksum(stored, actual));
    }

    let features = le_u32(bytes, 8);
    let has = |feature| features & feature != 0;
    let raid_disks = le_u32(bytes, 92);
    if !usize::try_from(raid_disks).is_ok_and(|count| (1..=MAX_ROLES).contains(&count)) {
        return Err(candidate.field("raid_disks"));
    }
    let component = le_u64(bytes, 80);
    if component > u64::MAX / super::SECTOR {
        return Err(candidate.field("size"));
    }
    let (data_offset, data_size) = (le_u64(bytes, 128), le_u64(bytes, 136));
    if data_offset
        .checked_add(data_size)
        .is_none_or(|end| end > candidate.sectors)
    {
        return Err(candidate.field("data_size"));
    }

    let places = (HEADER..end).step_by(2);
    let roles = try_collect(places.map(|offset| role(le_u16(bytes, offset))))?;
    let number = usize::try_from(le_u32(bytes, 160)).unwrap_or(usize::MAX);
    let mut own = roles.get(number).copied().unwrap_or(Role::Spare);
    if let Role::Active(slot) = own
        && has(RECOVERY_OFFSET)
        && le_u64(bytes, 152) < component
    {
        own = Role::Recovering(slot);
    }

    let name = &bytes[32..64];
    let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
    let resync_offset = le_u64(bytes, 208);
    Ok(Some(Member {
        version,
        group: array(bytes, 16),
        name: try_lossy_string(name)?,
        level: Level::from_word(le_u32(bytes, 72)),
        layout: Layout {
            word: le_u32(bytes, 76),
            recorded: has(RAID0_LAYOUT),
        },
        raid_disks,
        chunk: u64::from(le_u32(bytes, 88)),
        component,
        data_offset,
        data_size,
        number,
        role: own,
        roles,
        features,
        reshaping: has(RESHAPE_ACTIVE) && le_u64(bytes, 104) != u64::MAX,
        device: Some(array(bytes, 168)),
        events: le_u64(bytes, 200),
        created: seconds(le_u64(bytes, 64)),
        updated: seconds(le_u64(bytes, 192)),
        synced: (resync_offset != u64::MAX).then_some(resync_offset),
    }))
}

/// Adds the words of a superblock without the checksum itself. An odd number
/// of roles leaves half a word.
fn sum(bytes: &[u8]) -> u32 {
    let (words, half) = bytes.as_chunks::<4>();
    let half = half
        .first_chunk::<2>()
        .map(|half| u16::from_le_bytes(*half));
    checksum(
        words
            .iter()
            .enumerate()
            .filter(|(index, _)| index * 4 != CHECKSUM)
            .map(|(_, word)| u32::from_le_bytes(*word))
            .chain(half.map(u32::from)),
    )
}

fn role(word: u16) -> Role {
    match word {
        0xffff => Role::Spare,
        0xfffd => Role::Journal,
        // The numbers from 0xff00 are reserved, and so name no slot.
        0xff00.. => Role::Faulty,
        slot => Role::Active(u32::from(slot)),
    }
}

/// A time has the seconds in its low 40 bits, and the microseconds above.
const fn seconds(time: u64) -> u64 {
    time & ((1 << 40) - 1)
}

fn array(bytes: &[u8], offset: usize) -> [u8; 16] {
    core::array::from_fn(|index| bytes[offset + index])
}
