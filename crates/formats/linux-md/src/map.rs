//! The places of the data of an array.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use fsmnt_parser_core::block_map::{
    BlockMap, BlockMapError, ManagedVolume, Mapping, ParityLayout, Place, SecondParity, Segment,
    Syndrome,
};
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push, try_to_string};

use crate::member::SECTOR;
use crate::{Level, MdError, Member, Result, Unsupported};

/// The layout of a RAID 0 from before Linux 3.14, and the one after it.
const RAID0_ORIGINAL: u32 = 1;
const RAID0_ALTERNATE: u32 = 2;

/// The column of each slot: the index of the member, and the member.
type Slots<'a> = Vec<Option<(usize, &'a Member)>>;

/// Returns the volume of an array.
///
/// `members` are those of one group, in any order. The member with the largest
/// event counter describes the array. A slot without a usable member is `None`
/// in the map: its member is absent, old, faulty, or not fully recovered.
///
/// Only a member itself records how much a RAID 0 uses of it. If one is
/// missing and all others have the same size, it counts as one of this size.
///
/// # Errors
///
/// Returns an error if the members do not belong together, if the array has a
/// property of [`Unsupported`], if its geometry is impossible, or if the
/// places depend on the size of a missing member, or if there is no memory.
pub fn volumes(members: &[Member]) -> Result<Vec<ManagedVolume>> {
    let Some(newest) = members.iter().reduce(|best, member| {
        let rank = |member: &Member| (member.is_in_use(), member.events());
        if rank(member) > rank(best) {
            member
        } else {
            best
        }
    }) else {
        return Ok(Vec::new());
    };
    if members
        .iter()
        .any(|member| member.group() != newest.group())
    {
        return Err(MdError::MixedGroups);
    }
    if newest.unknown_features() != 0 {
        return Err(Unsupported::Features(newest.unknown_features()).into());
    }
    if newest.is_reshaping() {
        return Err(Unsupported::Reshape.into());
    }

    let mut slots: Slots<'_> = try_collect((0..newest.raid_disks()).map(|_| None))?;
    for (position, member) in members.iter().enumerate() {
        let Some(slot) = member.slot(newest) else {
            continue;
        };
        let rank = |member: &Member| (member.events(), !member.is_replacement());
        let place = &mut slots[index(slot)];
        if place.is_none_or(|(_, other)| rank(member) > rank(other)) {
            *place = Some((position, member));
        }
    }

    let segments = match newest.level() {
        Level::Linear => linear(newest, &slots)?,
        Level::Raid0 => striped(newest, &slots)?,
        Level::Other(level) => return Err(Unsupported::Level(level).into()),
        _ => try_collect([redundant(newest, &slots)?])?,
    };
    Ok(try_collect([ManagedVolume {
        id: identifier(newest.group())?,
        name: try_to_string(newest.name())?,
        map: BlockMap::new(segments)?,
    }])?)
}

/// Returns the usable units of each slot of a linear array or a RAID 0. A unit
/// is a number of sectors, and only whole units count.
fn sizes(slots: &Slots<'_>, unit: u64) -> impl Iterator<Item = Option<u64>> {
    slots
        .iter()
        .map(move |slot| slot.map(|(_, member)| member.data_sectors() / unit))
}

fn linear(newest: &Member, slots: &Slots<'_>) -> Result<Vec<Segment>> {
    let unit = newest.chunk_sectors().max(1);
    let mut segments = Vec::new();
    let mut start = 0_u64;
    for (slot, size) in (0..).zip(sizes(slots, unit)) {
        let size = size.ok_or(MdError::UnknownSize(slot))?;
        let length = bytes(size, unit)?;
        let segment = Segment {
            start,
            length,
            mapping: Mapping::Linear(place(slots[index(slot)], 0)),
        };
        try_push(&mut segments, segment)?;
        start = start.checked_add(length).ok_or(BlockMapError::Overflow)?;
    }
    Ok(segments)
}

/// Makes the zones of a RAID 0. Each zone ends where the smallest member of it
/// ends, and the next one has the members that are left.
fn striped(newest: &Member, slots: &Slots<'_>) -> Result<Vec<Segment>> {
    let unit = newest.chunk_sectors();
    if unit == 0 {
        return Err(BlockMapError::Geometry.into());
    }
    let sizes = raid0_sizes(slots, unit)?;
    let mut segments = Vec::new();
    // Both are in chunks: the first is on each member, the second in the volume.
    let (mut row, mut start) = (0_u64, 0_u64);
    loop {
        let mut columns = try_collect((0..sizes.len()).filter(|slot| sizes[*slot] > row))?;
        let Some(end) = columns.iter().map(|slot| sizes[*slot]).min() else {
            return Ok(segments);
        };
        let count = count(columns.len());
        // The kernel needs the layout only if a later zone has more than one
        // member. In the original layout, the chunk of the volume tells the
        // column. In the alternate one, the chunk of the zone does.
        if row > 0 && count > 1 {
            let layout = newest.layout();
            match layout.word {
                RAID0_ORIGINAL if layout.recorded => {
                    columns.rotate_left(usize::try_from(start % count).unwrap_or_default());
                }
                RAID0_ALTERNATE if layout.recorded => {}
                _ => return Err(Unsupported::UnrecordedLayout.into()),
            }
        }
        let chunks = (end - row)
            .checked_mul(count)
            .ok_or(BlockMapError::Overflow)?;
        let skipped = bytes(row, unit)?;
        let places = columns.iter().map(|slot| place(slots[*slot], skipped));
        let segment = Segment {
            start: bytes(start, unit)?,
            length: bytes(chunks, unit)?,
            mapping: Mapping::Striped {
                chunk: unit * SECTOR,
                columns: try_collect(places)?,
            },
        };
        try_push(&mut segments, segment)?;
        row = end;
        start = start.checked_add(chunks).ok_or(BlockMapError::Overflow)?;
    }
}

/// Returns the chunks of each slot of a RAID 0.
fn raid0_sizes(slots: &Slots<'_>, unit: u64) -> Result<Vec<u64>> {
    let mut present = sizes(slots, unit).flatten();
    let first = present.next();
    let common = first.filter(|first| present.all(|size| size == *first));
    let mut known = Vec::new();
    for (slot, size) in (0..).zip(sizes(slots, unit)) {
        let size = size.or(common).ok_or(MdError::UnknownSize(slot))?;
        try_push(&mut known, size)?;
    }
    Ok(known)
}

/// Makes the one segment of a level whose members all have the same size.
fn redundant(newest: &Member, slots: &Slots<'_>) -> Result<Segment> {
    let columns = try_collect(slots.iter().map(|slot| place(*slot, 0)))?;
    let size = newest.component_sectors();
    let level = newest.level();
    if level == Level::Raid1 {
        return Ok(Segment {
            start: 0,
            length: bytes(size, 1)?,
            mapping: Mapping::Mirrored(columns),
        });
    }

    let unit = newest.chunk_sectors();
    let rows = size.checked_div(unit).ok_or(BlockMapError::Geometry)?;
    let chunk = unit * SECTOR;
    let disks = count(columns.len());
    let layout = newest.layout().word;
    let unsupported = Unsupported::Layout {
        level: level.number(),
        layout,
    };
    let (data, mapping) = match level {
        Level::Raid10 => {
            let copies = near_copies(layout).ok_or(unsupported)?;
            let chunks = rows.checked_mul(disks).ok_or(BlockMapError::Overflow)?;
            return Ok(Segment {
                start: 0,
                length: bytes(chunks / count(copies), unit)?,
                mapping: Mapping::StripedCopies {
                    chunk,
                    copies,
                    columns,
                },
            });
        }
        Level::Raid6 => {
            let (layout, second, syndrome, first_stripe) =
                double_parity(layout).ok_or(unsupported)?;
            let mapping = Mapping::DoubleParity {
                chunk,
                layout,
                second,
                syndrome,
                first_stripe,
                columns,
            };
            (disks.checked_sub(2), mapping)
        }
        _ => {
            // The kernel does not look at the layout of a RAID 4.
            let layout = if level == Level::Raid4 {
                ParityLayout::Last
            } else {
                parity(layout).ok_or(unsupported)?
            };
            let mapping = Mapping::Parity {
                chunk,
                layout,
                first_stripe: 0,
                columns,
            };
            (disks.checked_sub(1), mapping)
        }
    };
    let chunks = rows
        .checked_mul(data.ok_or(BlockMapError::Geometry)?)
        .ok_or(BlockMapError::Overflow)?;
    Ok(Segment {
        start: 0,
        length: bytes(chunks, unit)?,
        mapping,
    })
}

/// Returns the copies of a RAID 10 if they are next to each other. The low byte
/// of a layout is the number of near copies, and the next one is the number of
/// far copies. Without far copies, the other bits only say where those would be.
fn near_copies(layout: u32) -> Option<usize> {
    let [near, far, variant, rest] = layout.to_le_bytes();
    if near < 2 || far != 1 || variant > 5 || rest != 0 {
        return None;
    }
    Some(usize::from(near))
}

const fn parity(layout: u32) -> Option<ParityLayout> {
    Some(match layout {
        0 => ParityLayout::LeftAsymmetric,
        1 => ParityLayout::RightAsymmetric,
        2 => ParityLayout::LeftSymmetric,
        3 => ParityLayout::RightSymmetric,
        4 => ParityLayout::First,
        5 => ParityLayout::Last,
        _ => return None,
    })
}

/// Returns the places of P and Q, the order of the data in Q, and the first
/// stripe of the rotation.
fn double_parity(layout: u32) -> Option<(ParityLayout, SecondParity, Syndrome, u64)> {
    use ParityLayout::{LeftAsymmetric, LeftSymmetric, RightAsymmetric};
    use SecondParity::{AfterP, BeforeP, LastColumn};
    use Syndrome::{AfterQ, ByColumn};

    Some(match layout {
        // Three layouts of DDF. Zero restart, N restart and N continue.
        8 => (RightAsymmetric, AfterP, ByColumn, 0),
        9 => (LeftAsymmetric, AfterP, ByColumn, 1),
        10 => (LeftSymmetric, BeforeP, ByColumn, 0),
        // A RAID 5 that became a RAID 6, with Q on the new member.
        16..=20 => (parity(layout - 16)?, LastColumn, AfterQ, 0),
        _ => (parity(layout)?, AfterP, AfterQ, 0),
    })
}

fn place(slot: Option<(usize, &Member)>, offset: u64) -> Option<Place> {
    slot.map(|(position, member)| Place {
        member: position,
        // The data of a member ends before the member does, so this fits.
        offset: member.data_offset() + offset,
    })
}

fn bytes(units: u64, unit: u64) -> Result<u64, BlockMapError> {
    units
        .checked_mul(unit)
        .and_then(|sectors| sectors.checked_mul(SECTOR))
        .ok_or(BlockMapError::Overflow)
}

/// A superblock names at most 1920 members, so a count fits each type.
fn index(number: u32) -> usize {
    usize::try_from(number).unwrap_or(usize::MAX)
}

fn count(number: usize) -> u64 {
    u64::try_from(number).unwrap_or(u64::MAX)
}

/// Writes the identifier as `mdadm` does, in four groups.
fn identifier(group: [u8; 16]) -> Result<String, OutOfMemory> {
    let mut text = String::new();
    text.try_reserve_exact(35)?;
    for (index, byte) in group.iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push(':');
        }
        // The text has space for all digits, and a write to it does not fail.
        let _ = write!(text, "{byte:02x}");
    }
    Ok(text)
}
