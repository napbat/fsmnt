//! Reads a volume that is on several members.

mod raid;

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::block_map::{BlockMap, Mapping, Place, Segment, Syndrome};
use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::{OutOfMemory, Spare};

use super::DeviceMember;
use crate::reader::{RangeError, clamp};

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
    /// The buffers of the reads that get back lost bytes.
    scratch: Spare<Vec<u8>>,
}

/// The most bytes that one step gets back from the parity. It limits the memory,
/// because a chunk can have any size.
const REBUILD_LENGTH: usize = 64 * 1024;

impl fmt::Debug for AssembledVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// Why an [`AssembledVolume`] cannot read some of its bytes, if the cause is
/// not an error of a member.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum VolumeReadError {
    /// The bytes are on a member that is missing, and no other member has what
    /// is necessary to get them back.
    #[error("a member of the volume is missing")]
    MissingMember,
}

impl From<VolumeReadError> for io::Error {
    fn from(error: VolumeReadError) -> Self {
        ErrorKind::Other.with_error(error)
    }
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
    pub fn new(map: BlockMap, members: Vec<Option<DeviceMember>>) -> Result<Self, AssemblyError> {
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
    ) -> Result<Self, AssemblyError> {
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
            scratch: Spare::new(),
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
    fn read_piece(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(segment) = self.map.segment_at(offset) else {
            return Ok(0);
        };
        let Segment {
            start,
            length,
            mapping,
        } = segment;
        let offset = offset - start;
        self.read_mapping(mapping, offset, at_most(buffer, length - offset))
    }
}

fn common_divisor(mut left: usize, mut right: usize) -> usize {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}

/// Cuts `buffer` to `length`.
fn at_most(buffer: &mut [u8], length: u64) -> &mut [u8] {
    let length = clamp(buffer.len(), length);
    &mut buffer[..length]
}

/// Why a column cannot give its bytes. A volume without a member gets this for
/// many reads, so it needs no allocation.
enum Lost {
    Missing,
    Overflow,
    Source(io::Error),
}

impl Lost {
    /// Gives an error if the bytes can still be there, because only the system
    /// has no memory.
    fn check(self) -> io::Result<Self> {
        match self {
            Self::Source(error) if io_error_kind(&error) == ErrorKind::OutOfMemory => Err(error),
            lost => Ok(lost),
        }
    }
}

impl From<Lost> for io::Error {
    fn from(lost: Lost) -> Self {
        match lost {
            Lost::Missing => VolumeReadError::MissingMember.into(),
            Lost::Overflow => RangeError::Overflow.into(),
            Lost::Source(error) => error,
        }
    }
}

impl AssembledVolume {
    /// Reads from the start of `buffer` to the end of the chunk, and returns the
    /// number of bytes. `offset` counts from the start of the segment.
    fn read_mapping(&self, mapping: &Mapping, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let in_chunk = |chunk: u64| (offset / chunk, offset % chunk);
        match mapping {
            Mapping::Zero => {
                buffer.fill(0);
                Ok(buffer.len())
            }
            Mapping::Linear(place) => {
                self.read_column(*place, offset, buffer)?;
                Ok(buffer.len())
            }
            Mapping::Mirrored(columns) => {
                self.read_first(columns.iter().map(|place| (*place, offset)), buffer)
            }
            Mapping::Striped { chunk, columns } => {
                let (index, within) = in_chunk(*chunk);
                let (row, column) = raid::divide(index, columns.len());
                let buffer = at_most(buffer, chunk - within);
                self.read_column(columns[column], row * chunk + within, buffer)?;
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
                self.read_first(places, buffer)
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
                self.read_stripe(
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
                self.read_stripe(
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
        &self,
        places: impl Iterator<Item = (Option<Place>, u64)>,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        let mut first_error = None;
        for (place, offset) in places {
            match self.read_column(place, offset, buffer) {
                Ok(()) => return Ok(buffer.len()),
                Err(error) => first_error = first_error.or(Some(error.check()?)),
            }
        }
        Err(first_error.unwrap_or(Lost::Missing).into())
    }

    fn read_stripe(
        &self,
        columns: &[Option<Place>],
        (stripe, syndrome): (raid::Stripe, Syndrome),
        offset: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        let Err(error) = self.read_column(columns[stripe.data], offset, buffer) else {
            return Ok(buffer.len());
        };
        let error = error.check()?;
        let buffer = at_most(buffer, REBUILD_LENGTH as u64);
        let mut column = self.take_scratch(buffer.len())?;
        let mut sum = self.take_scratch(buffer.len())?;
        let result = raid::rebuild(
            stripe,
            syndrome,
            columns.len(),
            |index, bytes| match self.read_column(columns[index], offset, bytes) {
                Ok(()) => Ok(true),
                Err(error) => error.check().map(|_| false),
            },
            raid::Scratch {
                column: &mut column[..buffer.len()],
                sum: &mut sum[..buffer.len()],
            },
            buffer,
        );
        self.scratch.put(column);
        self.scratch.put(sum);
        if result? {
            Ok(buffer.len())
        } else {
            Err(error.into())
        }
    }

    /// Returns a buffer of at least `length` bytes.
    fn take_scratch(&self, length: usize) -> Result<Vec<u8>, OutOfMemory> {
        let mut bytes = self.scratch.take().unwrap_or_default();
        if let Some(more) = length.checked_sub(bytes.len()) {
            bytes.try_reserve_exact(more)?;
            bytes.resize(length, 0);
        }
        Ok(bytes)
    }

    /// Fills `buffer` from one column.
    fn read_column(
        &self,
        place: Option<Place>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<(), Lost> {
        let place = place.ok_or(Lost::Missing)?;
        let member = self.members.get(place.member).and_then(Option::as_ref);
        let member = member.ok_or(Lost::Missing)?;
        let start = place.offset.checked_add(offset).ok_or(Lost::Overflow)?;
        member.read_exact_at(start, buffer).map_err(Lost::Source)
    }
}

impl ReadAt for AssembledVolume {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            match self.read_piece(offset + filled as u64, &mut buffer[filled..]) {
                Ok(0) => break,
                Ok(count) => filled += count,
                // The next read starts at the bad piece, and reports it.
                Err(_) if filled > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(filled)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.length())
    }
}

#[cfg(test)]
mod tests;
