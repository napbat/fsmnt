//! The log of a table that describes a virtual disk.
//!
//! The table of the valid data and the write-back cache have the same log: a header,
//! two places for a checkpoint with the whole table, and a ring of slots with the
//! changes after it. All numbers are little endian.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u32, le_u64};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_zeroed};

use crate::checksum::{crc32, crc32_without};
use crate::error::{Result, SpacesError, Structure, malformed, of_copy};
use crate::field::BLOCK;
use crate::guid::{Guid, mixed_endian};
use crate::hidden::HiddenDisk;

/// The bytes at the start of a header, a checkpoint and a slot.
const UNIT_HEADER: usize = 0x30;
const CHECKSUM: usize = 0x24;

/// The first bytes of a header, a checkpoint or a slot.
type Signature = [u8; 8];

const CHECKPOINT: Signature = *b"SPCHECK\0";
const SLOT: Signature = *b"SPSLOT\0\0";

/// The smallest header of a log, and the one of a checkpoint.
const LOG_HEADER: usize = 0x60;
const CHECKPOINT_HEADER: usize = 0x50;
/// Where the changes of a slot start.
const SLOT_HEADER: usize = 0x38;

/// A flag of a slot: it has no changes, but tells whether the cache is in use.
const MARKER: u32 = 1;

/// The limits for the ring of slots and for a checkpoint. Windows uses 4 MiB for the
/// ring.
const MAX_RING: u64 = 64 << 20;
const MAX_CHECKPOINT: u32 = 64 << 20;

/// What the two kinds of logs have in common.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LogKind {
    pub(crate) signature: Signature,
    pub(crate) structure: Structure,
}

/// A log with its header.
pub(crate) struct Log<'a> {
    disk: &'a HiddenDisk<'a>,
    kind: LogKind,
    /// The virtual disk, as the log stores its GUID.
    owner: [u8; 16],
    slots: u64,
    slot_length: usize,
    slot_count: u32,
    checkpoints: u64,
    checkpoint_length: u32,
    /// The three numbers of the header that depend on the kind.
    pub(crate) values: (u64, u32, u32),
}

/// The start of a unit that is valid.
#[derive(Clone, Copy, Debug)]
struct Unit {
    flags: u32,
    checksum: u32,
    sequence: u64,
}

/// What a part of the log has.
enum State {
    Valid(Unit),
    /// It belongs to the log, but its checksum is wrong.
    Damaged,
    /// Nobody wrote it, or it is from another virtual disk that used the space before.
    Other,
}

impl State {
    fn of(bytes: &[u8], signature: Signature, owner: &[u8; 16], least: usize) -> Self {
        if !bytes.starts_with(&signature) || !bytes[8..].starts_with(owner) {
            return Self::Other;
        }
        let checksum = le_u32(bytes, CHECKSUM);
        let length = usize::try_from(le_u32(bytes, 0x1C)).ok();
        let unit = length
            .filter(|&length| length >= least)
            .and_then(|length| bytes.get(..length))
            .filter(|unit| is_checksum(crc32_without(unit, CHECKSUM), checksum));
        if unit.is_none() {
            return Self::Damaged;
        }
        Self::Valid(Unit {
            flags: le_u32(bytes, 0x20),
            checksum,
            sequence: le_u64(bytes, 0x28),
        })
    }
}

impl<'a> Log<'a> {
    /// Opens the log of the virtual disk `owner` on a hidden disk.
    pub(crate) fn open(disk: &'a HiddenDisk<'a>, kind: LogKind, owner: Guid) -> Result<Self> {
        let error = |reason| malformed(kind.structure, reason);
        let mut log = Self {
            disk,
            kind,
            owner: mixed_endian(owner),
            slots: 0,
            slot_length: 0,
            slot_count: 0,
            checkpoints: 0,
            checkpoint_length: 0,
            values: (0, 0, 0),
        };
        let mut header = try_zeroed(BLOCK)?;
        let mut other = try_zeroed(BLOCK)?;
        let unit = log.read_unit(0, kind.signature, LOG_HEADER, &mut header, &mut other)?;
        if unit.is_none() {
            return Err(SpacesError::Missing(kind.structure));
        }
        log.slots = le_u64(&header, 0x30);
        let slot_length = le_u32(&header, 0x38);
        log.slot_count = le_u32(&header, 0x3C);
        log.checkpoints = le_u64(&header, 0x40);
        log.checkpoint_length = le_u32(&header, 0x48);
        log.values = (
            le_u64(&header, 0x50),
            le_u32(&header, 0x58),
            le_u32(&header, 0x5C),
        );
        let ring = u64::from(slot_length) * u64::from(log.slot_count);
        let places = 2 * u64::from(log.checkpoint_length);
        let is_valid = slot_length.is_power_of_two()
            && (4096..=65536).contains(&slot_length)
            && log.slot_count != 0
            && log.slots >= BLOCK as u64
            && log.checkpoint_length >= 4096
            && le_u32(&header, 0x4C) == 2
            && log
                .slots
                .checked_add(ring)
                .is_some_and(|end| end <= log.checkpoints)
            && log
                .checkpoints
                .checked_add(places)
                .is_some_and(|end| end <= disk.length());
        if !is_valid {
            return Err(error("the places of its log are impossible"));
        }
        if ring > MAX_RING {
            return Err(SpacesError::TooLarge(kind.structure));
        }
        log.slot_length =
            usize::try_from(slot_length).map_err(|_| SpacesError::TooLarge(kind.structure))?;
        Ok(log)
    }

    /// Reads the newest valid copy of a unit to `newest`, which gives its length.
    ///
    /// After a crash, a copy can have a unit that the others do not have. Returns
    /// `None` if no copy has such a unit.
    fn read_unit(
        &self,
        offset: u64,
        signature: Signature,
        least: usize,
        newest: &mut Vec<u8>,
        other: &mut Vec<u8>,
    ) -> Result<Option<Unit>> {
        let structure = self.kind.structure;
        let mut found = None::<Unit>;
        let mut is_damaged = false;
        let mut failure = Some(SpacesError::Missing(structure));
        for copy in 0..self.disk.copies() {
            if let Err(error) = of_copy(self.disk.read(copy, offset, other))? {
                failure = failure.and(Some(error));
                continue;
            }
            failure = None;
            match State::of(other, signature, &self.owner, least) {
                State::Valid(unit) => {
                    if le_u32(other, 0x18) != 1 {
                        return Err(SpacesError::Version {
                            structure,
                            version: le_u32(other, 0x18),
                        });
                    }
                    if let Some(last) = found
                        && last.sequence == unit.sequence
                        && last.checksum != unit.checksum
                    {
                        return Err(malformed(structure, "its copies do not agree"));
                    }
                    if found.is_none_or(|last| last.sequence < unit.sequence) {
                        found = Some(unit);
                        core::mem::swap(newest, other);
                    }
                }
                State::Damaged => is_damaged = true,
                State::Other => {}
            }
        }
        match (found, failure) {
            (Some(unit), _) => Ok(Some(unit)),
            (None, Some(error)) => Err(error),
            (None, None) if is_damaged => Err(SpacesError::Checksum(structure)),
            (None, None) => Ok(None),
        }
    }

    /// Calls `apply` for each change in the order of the log. It gets the bytes from
    /// the change on, and returns the length of the change.
    ///
    /// Returns whether the log has a checkpoint or a slot.
    pub(crate) fn replay(&self, mut apply: impl FnMut(&[u8]) -> Result<usize>) -> Result<bool> {
        let (mut sequence, first) = self.checkpoint(&mut apply)?;
        let mut slot = try_zeroed(self.slot_length)?;
        let mut other = try_zeroed(self.slot_length)?;
        let mut is_after_end = false;
        for number in 0..self.slot_count {
            // Both numbers are below the count, which has 32 bits.
            let number = (u64::from(first) + u64::from(number)) % u64::from(self.slot_count);
            let offset = self.slots + number * self.slot_length as u64;
            let unit = self.read_unit(offset, SLOT, UNIT_HEADER, &mut slot, &mut other)?;
            let Some(unit) = unit.filter(|unit| unit.sequence > sequence) else {
                is_after_end = true;
                continue;
            };
            if is_after_end {
                return Err(malformed(
                    self.kind.structure,
                    "a part of its log is missing",
                ));
            }
            sequence = unit.sequence;
            match unit.flags {
                0 => {
                    let count = le_u32(&slot, 0x30);
                    self.apply(&slot[SLOT_HEADER..], count, &mut apply)?;
                }
                MARKER => {}
                _ => return Err(malformed(self.kind.structure, "a slot has unknown flags")),
            }
        }
        Ok(sequence != 0)
    }

    /// Applies `count` changes, and returns their length.
    fn apply(
        &self,
        changes: &[u8],
        count: u32,
        apply: &mut impl FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        let mut position = 0;
        for _ in 0..count {
            let change = changes.get(position..).filter(|change| !change.is_empty());
            let change = change.ok_or(malformed(
                self.kind.structure,
                "its log has less changes than it tells",
            ))?;
            position += apply(change)?;
        }
        Ok(position)
    }

    /// Applies the newest checkpoint. Returns its sequence and the slot that follows,
    /// or zeros if there is none.
    fn checkpoint(&self, apply: &mut impl FnMut(&[u8]) -> Result<usize>) -> Result<(u64, u32)> {
        let error = |reason| malformed(self.kind.structure, reason);
        let mut header = try_zeroed(BLOCK)?;
        let mut other = try_zeroed(BLOCK)?;
        let mut newest = None::<(u64, u64)>;
        for place in 0..2 {
            let offset = self.checkpoints + place * u64::from(self.checkpoint_length);
            let least = CHECKPOINT_HEADER;
            let unit = self.read_unit(offset, CHECKPOINT, least, &mut header, &mut other)?;
            if let Some(unit) = unit
                && newest.is_none_or(|(sequence, _)| sequence < unit.sequence)
            {
                newest = Some((unit.sequence, offset));
            }
        }
        let Some((sequence, offset)) = newest else {
            return Ok((0, 0));
        };
        let least = CHECKPOINT_HEADER;
        self.read_unit(offset, CHECKPOINT, least, &mut header, &mut other)?;
        let length = le_u32(&header, 0x34);
        let first = le_u32(&header, 0x38);
        let changes = le_u64(&header, 0x40);
        let changes_length = le_u32(&header, 0x48);
        if changes < CHECKPOINT_HEADER as u64
            || changes.checked_add(u64::from(changes_length)) != Some(u64::from(length))
            || length > self.checkpoint_length
            || first >= self.slot_count
        {
            return Err(error("the numbers of its checkpoint are impossible"));
        }
        if length > MAX_CHECKPOINT {
            return Err(SpacesError::TooLarge(self.kind.structure));
        }
        let length =
            usize::try_from(length).map_err(|_| SpacesError::TooLarge(self.kind.structure))?;
        let changes = usize::try_from(changes).map_err(|_| error("its checkpoint is too large"))?;
        let mut bytes = try_zeroed(length)?;
        let checksum = le_u32(&header, 0x30);
        let is_read = self.read_checked(offset, changes, checksum, &mut bytes)?;
        if !is_read {
            return Err(SpacesError::Checksum(self.kind.structure));
        }
        let used = self.apply(&bytes[changes..], le_u32(&header, 0x4C), apply)?;
        if used != bytes.len() - changes {
            return Err(error("its checkpoint has more changes than it tells"));
        }
        Ok((sequence, first))
    }

    /// Reads the first copy of a checkpoint whose bytes from `changes` on match a
    /// checksum, and returns whether there is one.
    fn read_checked(
        &self,
        offset: u64,
        changes: usize,
        checksum: u32,
        bytes: &mut [u8],
    ) -> Result<bool> {
        for copy in 0..self.disk.copies() {
            let result = of_copy(self.disk.read(copy, offset, bytes))?;
            if result.is_ok() && is_checksum(crc32(&bytes[changes..]), checksum) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// The units of a table that are set: the first one and the one after the last one
/// of each range. The ranges are in order, and they do not touch.
pub(crate) type Ranges = Vec<(u32, u32)>;

/// Decodes which of `count` units are set.
pub(crate) fn decode_ranges(
    encoding: u16,
    data: &[u8],
    count: u32,
    structure: Structure,
) -> Result<Ranges> {
    let mut ranges = Ranges::new();
    let mut position = 0_u32;
    let mut add = |length: u32, is_set: bool| -> Result<(), OutOfMemory> {
        let end = position.saturating_add(length);
        if is_set {
            match ranges.last_mut() {
                Some((_, last)) if *last == position => *last = end,
                _ => try_push(&mut ranges, (position, end))?,
            }
        }
        position = end;
        Ok(())
    };
    match encoding {
        // One bit for each unit.
        1 if Ok(data.len()) == usize::try_from(count.div_ceil(8)) => {
            for unit in 0..count {
                let byte = data[(unit / 8) as usize];
                add(1, byte >> (unit % 8) & 1 == 1)?;
            }
        }
        // Lengths, where the highest bit tells whether the units are set.
        2 if data.len().is_multiple_of(2) => {
            for word in data.as_chunks().0 {
                let word = u16::from_le_bytes(*word);
                let length = match word & 0x7FFF {
                    0 => 0x8000,
                    length => u32::from(length),
                };
                add(length, word & 0x8000 != 0)?;
            }
        }
        3 if data.is_empty() => add(count, true)?,
        _ => return Err(malformed(structure, "a change in its log is not valid")),
    }
    if position != count {
        return Err(malformed(
            structure,
            "a change in its log has another length",
        ));
    }
    Ok(ranges)
}
