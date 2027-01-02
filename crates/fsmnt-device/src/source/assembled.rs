//! Reads a volume that is on several members.

mod raid;

use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom};

use fsmnt_parser_core::block_map::{BlockMap, Mapping, Place, Segment, Syndrome};

use super::DeviceMember;

/// The bytes of a volume that a volume manager or a RAID puts together.
///
/// It reads through a [`BlockMap`]. If a member is missing, or if a sector of
/// it is bad, the bytes come from a mirror or from the parity.
///
/// A filesystem that maps its own members, such as Btrfs, gets a
/// [`DeviceSet`](super::DeviceSet) instead.
pub struct AssembledVolume {
    map: BlockMap,
    members: Vec<Option<DeviceMember>>,
    sector_size: u32,
    position: u64,
}

impl std::fmt::Debug for AssembledVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssembledVolume")
            .field("length", &self.map.length())
            .field("members", &self.members)
            .finish_non_exhaustive()
    }
}

/// Why an [`AssembledVolume`] cannot be made.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AssemblyError {
    /// The map uses a member that is not in the list.
    #[error("the map uses member {member}, but there are only {count} members")]
    UnknownMember {
        /// The index in the map.
        member: usize,
        /// The length of the list.
        count: usize,
    },
    /// So many members are missing that some bytes are lost.
    #[error("too many members are missing: {lost} of {length} bytes of the volume are lost")]
    Incomplete {
        /// The bytes that cannot be read.
        lost: u64,
        /// The length of the volume.
        length: u64,
    },
}

impl AssembledVolume {
    /// Puts a volume together. `members` has the order that the map uses, with
    /// `None` for a member that is missing.
    ///
    /// # Errors
    ///
    /// Returns an error if a part of the volume cannot be read without the
    /// missing members. Use [`new_incomplete`](Self::new_incomplete) to read the
    /// rest.
    pub fn new(
        map: BlockMap,
        members: Vec<Option<DeviceMember>>,
    ) -> std::result::Result<Self, AssemblyError> {
        let volume = Self::new_incomplete(map, members)?;
        match volume.lost_bytes() {
            0 => Ok(volume),
            lost => Err(AssemblyError::Incomplete {
                lost,
                length: volume.length(),
            }),
        }
    }

    /// Puts a volume together, also if a part of it is lost. A read of such a
    /// part gives an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the map uses a member that is not in the list.
    pub fn new_incomplete(
        map: BlockMap,
        members: Vec<Option<DeviceMember>>,
    ) -> std::result::Result<Self, AssemblyError> {
        for segment in map.segments() {
            for place in segment.mapping.columns().iter().flatten() {
                if place.member >= members.len() {
                    return Err(AssemblyError::UnknownMember {
                        member: place.member,
                        count: members.len(),
                    });
                }
            }
        }
        // A filesystem on the volume sees the largest sector.
        let sizes = members.iter().flatten().map(DeviceMember::sector_size);
        Ok(Self {
            sector_size: sizes.max().unwrap_or(512),
            map,
            members,
            position: 0,
        })
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.map.length()
    }

    /// Returns the largest logical sector size of the members.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Returns the length of all segments with a part that is lost because
    /// members are missing. It does not know about bad sectors.
    #[must_use]
    pub fn lost_bytes(&self) -> u64 {
        let segments = self.map.segments().iter();
        segments
            .filter(|segment| !self.can_read(&segment.mapping))
            .map(|segment| segment.length)
            .sum()
    }

    fn can_read(&self, mapping: &Mapping) -> bool {
        let is_there =
            |place: &Option<Place>| place.is_some_and(|place| self.members[place.member].is_some());
        let columns = mapping.columns();
        let missing = columns.iter().filter(|place| !is_there(place)).count();
        match mapping {
            Mapping::Zero => true,
            Mapping::Linear(_) | Mapping::Striped { .. } => missing == 0,
            Mapping::Mirrored(_) => missing < columns.len(),
            Mapping::Parity { .. } => missing <= 1,
            Mapping::DoubleParity { .. } => missing <= 2,
            // Each chunk starts at a multiple of `copies`, so after all turns a
            // group of copies starts at each multiple of the common divisor.
            Mapping::StripedCopies { copies, .. } => {
                let step = common_divisor(*copies, columns.len());
                (0..columns.len()).step_by(step).all(|start| {
                    (0..*copies).any(|copy| is_there(&columns[(start + copy) % columns.len()]))
                })
            }
        }
    }

    /// Reads from one piece of one segment, and returns the number of bytes.
    fn read_piece(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let Some(segment) = self.map.segment_at(self.position) else {
            return Ok(0);
        };
        let Segment {
            start,
            length,
            mapping,
        } = segment;
        let offset = self.position - start;
        let buffer = at_most(buffer, length - offset);
        let count = read_mapping(&mut self.members, mapping, offset, buffer)?;
        self.position += u64::try_from(count).expect("a buffer length fits u64");
        Ok(count)
    }
}

fn common_divisor(left: usize, right: usize) -> usize {
    if right == 0 {
        left
    } else {
        common_divisor(right, left % right)
    }
}

/// Cuts `buffer` to `length`.
fn at_most(buffer: &mut [u8], length: u64) -> &mut [u8] {
    let length = usize::try_from(length).map_or(buffer.len(), |length| length.min(buffer.len()));
    &mut buffer[..length]
}

/// Reads from the start of `buffer` to the end of the chunk, and returns the
/// number of bytes. `offset` counts from the start of the segment.
fn read_mapping(
    members: &mut [Option<DeviceMember>],
    mapping: &Mapping,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize> {
    let in_chunk = |chunk: u64| (offset / chunk, offset % chunk);
    match mapping {
        Mapping::Zero => {
            buffer.fill(0);
            Ok(buffer.len())
        }
        Mapping::Linear(place) => {
            read_column(members, *place, offset, buffer)?;
            Ok(buffer.len())
        }
        Mapping::Mirrored(columns) => read_first(
            members,
            columns.iter().map(|place| (*place, offset)),
            buffer,
        ),
        Mapping::Striped { chunk, columns } => {
            let (index, within) = in_chunk(*chunk);
            let (row, column) = raid::divide(index, columns.len());
            let buffer = at_most(buffer, chunk - within);
            read_column(members, columns[column], row * chunk + within, buffer)?;
            Ok(buffer.len())
        }
        Mapping::StripedCopies {
            chunk,
            copies,
            columns,
        } => {
            let (index, within) = in_chunk(*chunk);
            let buffer = at_most(buffer, chunk - within);
            let (rows, start) = raid::divide(index, columns.len());
            let places = (0..*copies).map(|copy| {
                let (more_rows, column) = raid::divide(
                    u64::try_from(start * copies + copy).unwrap_or(u64::MAX),
                    columns.len(),
                );
                let copies = u64::try_from(*copies).unwrap_or(u64::MAX);
                let row = rows.saturating_mul(copies).saturating_add(more_rows);
                let offset = row.saturating_mul(*chunk).saturating_add(within);
                (columns[column], offset)
            });
            read_first(members, places, buffer)
        }
        Mapping::Parity {
            chunk,
            layout,
            first_stripe,
            columns,
        } => {
            let (index, within) = in_chunk(*chunk);
            let rotation = raid::Rotation {
                layout: *layout,
                first_stripe: *first_stripe,
                columns: columns.len(),
            };
            let stripe = rotation.with_parity(index);
            let buffer = at_most(buffer, chunk - within);
            read_stripe(
                members,
                columns,
                (stripe, Syndrome::AfterQ),
                stripe.row * chunk + within,
                buffer,
            )
        }
        Mapping::DoubleParity {
            chunk,
            layout,
            second,
            syndrome,
            first_stripe,
            columns,
        } => {
            let (index, within) = in_chunk(*chunk);
            let rotation = raid::Rotation {
                layout: *layout,
                first_stripe: *first_stripe,
                columns: columns.len(),
            };
            let stripe = rotation.with_double_parity(*second, index);
            let buffer = at_most(buffer, chunk - within);
            read_stripe(
                members,
                columns,
                (stripe, *syndrome),
                stripe.row * chunk + within,
                buffer,
            )
        }
    }
}

/// Reads the first copy that is good.
fn read_first(
    members: &mut [Option<DeviceMember>],
    places: impl Iterator<Item = (Option<Place>, u64)>,
    buffer: &mut [u8],
) -> Result<usize> {
    let mut first_error = None;
    for (place, offset) in places {
        match read_column(members, place, offset, buffer) {
            Ok(()) => return Ok(buffer.len()),
            Err(error) => first_error = first_error.or(Some(error)),
        }
    }
    Err(first_error.unwrap_or_else(missing))
}

fn read_stripe(
    members: &mut [Option<DeviceMember>],
    columns: &[Option<Place>],
    (stripe, syndrome): (raid::Stripe, Syndrome),
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize> {
    let Err(error) = read_column(members, columns[stripe.data], offset, buffer) else {
        return Ok(buffer.len());
    };
    let others: Vec<Option<Vec<u8>>> = columns
        .iter()
        .enumerate()
        .map(|(column, place)| {
            if column == stripe.data {
                return None;
            }
            let mut bytes = vec![0; buffer.len()];
            read_column(members, *place, offset, &mut bytes).ok()?;
            Some(bytes)
        })
        .collect();
    raid::rebuild(stripe, syndrome, &others, buffer).ok_or(error)?;
    Ok(buffer.len())
}

/// Fills `buffer` from one column.
fn read_column(
    members: &mut [Option<DeviceMember>],
    place: Option<Place>,
    offset: u64,
    buffer: &mut [u8],
) -> Result<()> {
    let place = place.ok_or_else(missing)?;
    let member = members
        .get_mut(place.member)
        .and_then(Option::as_mut)
        .ok_or_else(missing)?;
    let start = place
        .offset
        .checked_add(offset)
        .ok_or(ErrorKind::InvalidData)?;
    let reader = member.reader_mut();
    reader.seek(SeekFrom::Start(start))?;
    reader.read_exact(buffer)
}

fn missing() -> Error {
    Error::new(ErrorKind::NotFound, "a member of the volume is missing")
}

impl Read for AssembledVolume {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            match self.read_piece(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                // The next read starts at the bad piece, and reports it.
                Err(_) if filled > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(filled)
    }
}

impl Seek for AssembledVolume {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        let target = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
            SeekFrom::End(offset) => self.length().checked_add_signed(offset),
        };
        self.position =
            target.ok_or_else(|| Error::new(ErrorKind::InvalidInput, "a seek before the start"))?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests;
