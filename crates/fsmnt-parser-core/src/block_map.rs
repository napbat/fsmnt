//! Where the bytes of a volume are on its members.
//!
//! A parser of a volume manager makes a [`BlockMap`] from the metadata on the
//! disks. It reads no content. `fsmnt-device` reads a volume through the map.

use alloc::string::String;
use alloc::vec::Vec;

/// A position on a member, which is a disk or a partition.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Place {
    /// The index of the member in the list that the caller gave to the parser.
    pub member: usize,
    /// The offset on the member, in bytes.
    pub offset: u64,
}

/// How a RAID with parity moves the parity from one stripe to the next.
///
/// In a *symmetric* layout, the data of a stripe starts after its parity. In
/// an *asymmetric* layout, it starts at the first column.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ParityLayout {
    /// The parity starts at the last column and moves down.
    LeftAsymmetric,
    /// The parity starts at the last column and moves down.
    LeftSymmetric,
    /// The parity starts at the first column and moves up.
    RightAsymmetric,
    /// The parity starts at the first column and moves up.
    RightSymmetric,
    /// The parity is always in the first columns.
    First,
    /// The parity is always in the last columns.
    Last,
}

/// Where a RAID 6 puts Q, the second parity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SecondParity {
    /// In the column after P. After the last column comes the first one.
    AfterP,
    /// In the column before P. The data starts after P, as in a symmetric
    /// layout.
    BeforeP,
    /// Always in the last column. The others are a RAID 5 with the
    /// [`ParityLayout`].
    LastColumn,
}

/// Which power of the generator each data column has in Q.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Syndrome {
    /// The data columns count 0, 1, 2 from the column after Q, go round after
    /// the last column, and leave out P. This is the normal order of md.
    AfterQ,
    /// The power is the index of the column. P and Q have an index too, but add
    /// nothing. This is the order of DDF and of the default RAID 6 of LVM.
    ByColumn,
}

/// How the bytes of a [`Segment`] are on the members.
///
/// A column is `None` if its member is missing. The offset of a [`Place`] is
/// the one of the first byte of the segment in that column.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Mapping {
    /// One piece. Without a place, its bytes are lost.
    Linear(Option<Place>),
    /// The same bytes on each column.
    Mirrored(Vec<Option<Place>>),
    /// Chunks that go round the columns (RAID 0).
    Striped {
        /// The bytes of one chunk.
        chunk: u64,
        /// The columns in their order.
        columns: Vec<Option<Place>>,
    },
    /// Each chunk is on `copies` columns next to each other, and the next chunk
    /// continues after them (the *near* layout of RAID 10).
    StripedCopies {
        /// The bytes of one chunk.
        chunk: u64,
        /// The number of copies.
        copies: usize,
        /// The columns in their order.
        columns: Vec<Option<Place>>,
    },
    /// One parity chunk in each stripe (RAID 4 and 5), the XOR of the others.
    Parity {
        /// The bytes of one chunk.
        chunk: u64,
        /// The place of the parity.
        layout: ParityLayout,
        /// The place of the first stripe of the segment in the rotation of the
        /// parity. It does not change the offset in a column.
        first_stripe: u64,
        /// The columns in their order.
        columns: Vec<Option<Place>>,
    },
    /// Two parity chunks in each stripe (RAID 6): P as in RAID 5, and Q.
    DoubleParity {
        /// The bytes of one chunk.
        chunk: u64,
        /// The place of P.
        layout: ParityLayout,
        /// The place of Q.
        second: SecondParity,
        /// How Q counts the data columns.
        syndrome: Syndrome,
        /// The place of the first stripe of the segment in the rotation of the
        /// parity. It does not change the offset in a column.
        first_stripe: u64,
        /// The columns in their order.
        columns: Vec<Option<Place>>,
    },
    /// Bytes that nobody wrote. They read as zeros.
    Zero,
}

/// A part of a volume with one mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    /// The first byte in the volume.
    pub start: u64,
    /// The length in bytes.
    pub length: u64,
    /// Where the bytes are.
    pub mapping: Mapping,
}

/// The whole map of a volume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockMap {
    segments: Vec<Segment>,
    length: u64,
}

/// A volume that a volume manager puts together from members.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagedVolume {
    /// The identifier that the metadata gives to the volume. It stays the same
    /// when the disks move to another computer.
    pub id: String,
    /// The name for a person, such as `group/root` for LVM. It can be empty.
    pub name: String,
    /// Where the bytes of the volume are.
    pub map: BlockMap,
}

/// Why segments do not make a [`BlockMap`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockMapError {
    /// A segment is empty, overlaps another one, or leaves a gap.
    Segments,
    /// A chunk has no bytes, or a mapping has too few columns.
    Geometry,
    /// An offset does not fit 64 bits.
    Overflow,
}

impl core::fmt::Display for BlockMapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Segments => "the segments of the volume overlap or leave a gap",
            Self::Geometry => "a segment of the volume has an impossible geometry",
            Self::Overflow => "the volume is too large",
        })
    }
}

impl core::error::Error for BlockMapError {}

impl BlockMap {
    /// Makes a map from segments in any order. They must cover the volume from
    /// its first byte without a gap.
    ///
    /// # Errors
    ///
    /// Returns an error if the segments or their geometry are not valid, so a
    /// reader can use each value of a map without a check.
    pub fn new(mut segments: Vec<Segment>) -> Result<Self, BlockMapError> {
        segments.sort_unstable_by_key(|segment| segment.start);
        let mut length = 0_u64;
        for segment in &segments {
            if segment.start != length || segment.length == 0 {
                return Err(BlockMapError::Segments);
            }
            length = length
                .checked_add(segment.length)
                .ok_or(BlockMapError::Overflow)?;
            segment.mapping.check(segment.length)?;
        }
        if segments.is_empty() {
            return Err(BlockMapError::Segments);
        }
        Ok(Self { segments, length })
    }

    /// Gives each member another index. A parser counts the members that it got,
    /// and its caller can have a longer list.
    #[must_use]
    pub fn with_members(mut self, index: impl Fn(usize) -> usize) -> Self {
        for segment in &mut self.segments {
            for place in segment.mapping.columns_mut().iter_mut().flatten() {
                place.member = index(place.member);
            }
        }
        self
    }

    /// Returns the segments in the order of the volume.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Returns the length of the volume in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Returns the segment that holds the byte at `offset`.
    #[must_use]
    pub fn segment_at(&self, offset: u64) -> Option<&Segment> {
        if offset >= self.length {
            return None;
        }
        let after = self
            .segments
            .partition_point(|segment| segment.start <= offset);
        self.segments.get(after.checked_sub(1)?)
    }
}

impl Mapping {
    /// Returns the columns. One piece is one column.
    #[must_use]
    pub fn columns(&self) -> &[Option<Place>] {
        match self {
            Self::Linear(place) => core::slice::from_ref(place),
            Self::Mirrored(columns)
            | Self::Striped { columns, .. }
            | Self::StripedCopies { columns, .. }
            | Self::Parity { columns, .. }
            | Self::DoubleParity { columns, .. } => columns,
            Self::Zero => &[],
        }
    }

    fn columns_mut(&mut self) -> &mut [Option<Place>] {
        match self {
            Self::Linear(place) => core::slice::from_mut(place),
            Self::Mirrored(columns)
            | Self::Striped { columns, .. }
            | Self::StripedCopies { columns, .. }
            | Self::Parity { columns, .. }
            | Self::DoubleParity { columns, .. } => columns,
            Self::Zero => &mut [],
        }
    }

    fn check(&self, length: u64) -> Result<(), BlockMapError> {
        let (chunk, least) = match self {
            Self::Zero => return Ok(()),
            Self::Linear(_) | Self::Mirrored(_) => (1, 1),
            Self::Striped { chunk, .. } => (*chunk, 1),
            Self::StripedCopies { chunk, copies, .. } => (*chunk, (*copies).max(1)),
            Self::Parity { chunk, .. } => (*chunk, 2),
            Self::DoubleParity { chunk, .. } => (*chunk, 4),
        };
        let no_copy = matches!(self, Self::StripedCopies { copies: 0, .. });
        if chunk == 0 || no_copy || self.columns().len() < least {
            return Err(BlockMapError::Geometry);
        }
        if let Self::Parity { first_stripe, .. } | Self::DoubleParity { first_stripe, .. } = self {
            first_stripe
                .checked_add(length)
                .ok_or(BlockMapError::Overflow)?;
        }
        // No column holds more than the segment and one chunk.
        let end = length.checked_add(chunk).ok_or(BlockMapError::Overflow)?;
        for place in self.columns().iter().flatten() {
            place
                .offset
                .checked_add(end)
                .ok_or(BlockMapError::Overflow)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn linear(start: u64, length: u64, offset: u64) -> Segment {
        Segment {
            start,
            length,
            mapping: Mapping::Linear(Some(Place { member: 0, offset })),
        }
    }

    #[test]
    fn segments_cover_the_volume_in_order() {
        let map = BlockMap::new(vec![linear(10, 5, 100), linear(0, 10, 50)]).expect("a map");
        assert_eq!(map.length(), 15);
        let start_at = |offset| map.segment_at(offset).map(|segment| segment.start);
        assert_eq!(
            [start_at(0), start_at(9), start_at(10), start_at(15)],
            [Some(0), Some(0), Some(10), None]
        );
    }

    #[test]
    fn hostile_segments_are_refused() {
        let striped = |chunk, count| Segment {
            start: 0,
            length: 8,
            mapping: Mapping::Parity {
                chunk,
                layout: ParityLayout::LeftSymmetric,
                first_stripe: 0,
                columns: vec![None; count],
            },
        };
        for (segments, expected) in [
            (vec![], BlockMapError::Segments),
            (vec![linear(1, 1, 0)], BlockMapError::Segments),
            (vec![linear(0, 0, 0)], BlockMapError::Segments),
            (
                vec![linear(0, 4, 0), linear(3, 4, 0)],
                BlockMapError::Segments,
            ),
            (vec![linear(0, 4, u64::MAX - 2)], BlockMapError::Overflow),
            (
                vec![linear(0, 4, 0), linear(4, u64::MAX, 0)],
                BlockMapError::Overflow,
            ),
            (vec![striped(0, 3)], BlockMapError::Geometry),
            (vec![striped(4, 1)], BlockMapError::Geometry),
        ] {
            assert_eq!(BlockMap::new(segments), Err(expected));
        }
    }
}
