//! The superblock of the format 0.90. It consists of words in the byte order
//! of the computer that made it.

use alloc::string::String;

use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::try_collect;

use super::{Candidate, Layout, Level, MAGIC, Member, Role, SECTOR, Version, checksum};
use crate::Result;

/// The number of descriptors of devices.
const DISKS: usize = 27;
const CHECKSUM: usize = 38;
const DESCRIPTORS: usize = 128;
const DESCRIPTOR_WORDS: usize = 32;
/// The descriptor of the member that holds the superblock.
const THIS_DISK: usize = 992;

const STATE_FAULTY: u32 = 1 << 0;
const STATE_ACTIVE: u32 = 1 << 1;
const STATE_SYNC: u32 = 1 << 2;

pub(super) fn parse(candidate: &Candidate<'_>) -> Result<Option<Member>> {
    let (words, _) = candidate.bytes.as_chunks::<4>();
    let is_big_endian = words[0] == MAGIC.to_be_bytes();
    let word = |index: usize| {
        if is_big_endian {
            u32::from_be_bytes(words[index])
        } else {
            u32::from_le_bytes(words[index])
        }
    };
    // The high half of a number of 64 bits comes first in the big byte order.
    let long = |index: usize| {
        let (high, low) = if is_big_endian {
            (word(index), word(index + 1))
        } else {
            (word(index + 1), word(index))
        };
        u64::from(high) << 32 | u64::from(low)
    };
    let minor = word(2);
    if word(0) != MAGIC || word(1) != 0 || !matches!(minor, 90 | 91) {
        return Ok(None);
    }
    let stored = word(CHECKSUM);
    let actual = checksum(
        (0..words.len())
            .filter(|index| *index != CHECKSUM)
            .map(word),
    );
    // Some computers stored a sum that is already folded to 16 bits.
    if !is_checksum(fold(actual), fold(stored)) {
        return Err(candidate.checksum(stored, actual));
    }

    let raid_disks = word(10);
    if !usize::try_from(raid_disks).is_ok_and(|count| (1..=DISKS).contains(&count)) {
        return Err(candidate.field("raid_disks"));
    }
    let chunk_bytes = word(65);
    if !chunk_bytes.is_multiple_of(512) {
        return Err(candidate.field("chunk_size"));
    }
    let level = Level::from_word(word(7));
    // The size is in KiB. The data ends where the superblock starts.
    let component = u64::from(word(8)) * 2;
    if level.has_one_size() && component > candidate.start {
        return Err(candidate.field("size"));
    }

    let roles = try_collect((0..DISKS).map(|index| {
        let descriptor = DESCRIPTORS + index * DESCRIPTOR_WORDS;
        role(word(descriptor + 3), word(descriptor + 4))
    }))?;
    let number = usize::try_from(word(THIS_DISK)).unwrap_or(usize::MAX);
    let is_clean = word(33) & 1 != 0;
    let mut group = [0; 16];
    for (bytes, index) in group.as_chunks_mut::<4>().0.iter_mut().zip([5, 13, 14, 15]) {
        *bytes = word(index).to_be_bytes();
    }
    // The point of a resync is valid only for the event that it belongs to.
    let resync = if long(39) == long(41) { word(43) } else { 0 };
    Ok(Some(Member {
        version: Version::V0_90,
        group,
        name: String::new(),
        level,
        layout: Layout {
            word: word(64),
            recorded: false,
        },
        raid_disks,
        chunk: u64::from(chunk_bytes) / SECTOR,
        component,
        data_offset: 0,
        data_size: candidate.start,
        number,
        role: roles.get(number).copied().unwrap_or(Role::Spare),
        roles,
        features: 0,
        reshaping: minor == 91 && long(44) != u64::MAX,
        device: None,
        events: long(39),
        created: u64::from(word(6)),
        updated: u64::from(word(32)),
        synced: (!is_clean).then_some(u64::from(resync)),
    }))
}

const fn role(slot: u32, state: u32) -> Role {
    if state & STATE_FAULTY != 0 {
        Role::Faulty
    } else if state & STATE_SYNC != 0 {
        Role::Active(slot)
    } else if state & STATE_ACTIVE != 0 {
        Role::Recovering(slot)
    } else {
        Role::Spare
    }
}

const fn fold(sum: u32) -> u32 {
    let sum = (sum & 0xffff) + (sum >> 16);
    (sum & 0xffff) + (sum >> 16)
}
