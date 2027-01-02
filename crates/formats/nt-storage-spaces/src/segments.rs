//! The parts of a virtual disk, and how to cut a range out of them.

use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{Mapping, ParityLayout, Place, Segment};
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push};

use crate::error::{Result, SpacesError, Structure};

/// The limit for the parts of one virtual disk. It stops a small log that describes
/// a huge map.
const MAX_PARTS: usize = 1 << 20;

/// How the bytes of a part are on the columns. A column without a place is missing
/// or out of date.
#[derive(Clone, Debug)]
pub(crate) enum Layout {
    /// Nobody wrote the bytes.
    Zeros,
    /// Each column has the same bytes.
    Copies(Vec<Option<Place>>),
    /// Chunks go round the columns. The copies of a column are next to each other.
    Striped {
        chunk: u64,
        copies: usize,
        columns: Vec<Option<Place>>,
    },
    /// Each stripe has one parity chunk. It is in the last column first, and moves
    /// down. The data starts after it.
    Parity {
        chunk: u64,
        first_stripe: u64,
        columns: Vec<Option<Place>>,
    },
    /// A piece of one chunk of a stripe with parity. The first column has the bytes,
    /// and the XOR of the others gives them too.
    PieceOfParity(Vec<Option<Place>>),
}

#[derive(Clone, Debug)]
struct Part {
    start: u64,
    length: u64,
    layout: Layout,
}

/// Parts that follow each other without a gap.
#[derive(Debug, Default)]
pub(crate) struct Segments(Vec<Part>);

/// The places of the bytes at an offset of a part without parity.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Piece<'a> {
    /// The columns with the bytes. Each one has the same bytes.
    pub(crate) columns: &'a [Option<Place>],
    /// The offset from the places of the columns.
    pub(crate) offset: u64,
    /// The number of bytes to the end of the chunk.
    pub(crate) length: u64,
}

impl Segments {
    /// Makes the segments of a block map.
    pub(crate) fn into_segments(self) -> Result<Vec<Segment>, OutOfMemory> {
        try_collect(self.0.into_iter().map(|part| Segment {
            start: part.start,
            length: part.length,
            mapping: part.layout.into_mapping(part.length),
        }))
    }

    /// Adds a part after the last one.
    pub(crate) fn push(&mut self, start: u64, length: u64, layout: Layout) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        if let Some(last) = self.0.last_mut()
            && last.layout.continues(last.length, &layout)
        {
            last.length += length;
            return Ok(());
        }
        if self.0.len() == MAX_PARTS {
            return Err(SpacesError::TooLarge(Structure::Space));
        }
        let part = Part {
            start,
            length,
            layout,
        };
        try_push(&mut self.0, part)?;
        Ok(())
    }

    /// Returns the largest number of copies of a part.
    pub(crate) fn copies(&self) -> usize {
        let copies = self.0.iter().map(|part| match &part.layout {
            Layout::Copies(columns) => columns.len(),
            Layout::Striped { copies, .. } => *copies,
            Layout::Zeros | Layout::Parity { .. } | Layout::PieceOfParity(_) => 0,
        });
        copies.max().unwrap_or(0)
    }

    /// Returns the part with the byte at `offset`.
    fn at(&self, offset: u64) -> Option<&Part> {
        let after = self.0.partition_point(|part| part.start <= offset);
        let part = self.0.get(after.checked_sub(1)?)?;
        (offset - part.start < part.length).then_some(part)
    }

    /// Returns the places of the bytes at `offset`. A part that reads as zeros or that
    /// has a parity has none.
    pub(crate) fn piece_at(&self, offset: u64) -> Option<Piece<'_>> {
        let part = self.at(offset)?;
        let within = offset - part.start;
        let piece = part.layout.piece(within)?;
        Some(Piece {
            length: piece.length.min(part.length - within),
            ..piece
        })
    }

    /// Adds `length` bytes from the offset `from` of these parts to `target`, at the
    /// offset `to`.
    ///
    /// Returns whether all of these bytes are in the parts.
    pub(crate) fn copy_range(
        &self,
        mut from: u64,
        mut to: u64,
        mut length: u64,
        target: &mut Self,
    ) -> Result<bool> {
        while length > 0 {
            let Some(part) = self.at(from) else {
                return Ok(false);
            };
            let within = from - part.start;
            let rest = (part.length - within).min(length);
            let (count, layout) = part.layout.cut(within, rest)?;
            target.push(to, count, layout)?;
            from += count;
            to += count;
            length -= count;
        }
        Ok(true)
    }
}

/// Divides by a number of columns.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the rest is below a value of the type usize"
)]
const fn divide(value: u64, columns: usize) -> (u64, usize) {
    let columns = columns as u64;
    (value / columns, (value % columns) as usize)
}

/// Returns places that are `by` bytes later.
fn moved<'a>(
    places: impl IntoIterator<Item = &'a Option<Place>>,
    by: u64,
) -> Result<Vec<Option<Place>>, OutOfMemory> {
    try_collect(places.into_iter().map(|place| {
        place.map(|place| Place {
            // `Pool::place` checked that the whole extent is on the disk.
            offset: place.offset + by,
            ..place
        })
    }))
}

impl Layout {
    fn into_mapping(self, length: u64) -> Mapping {
        match self {
            Self::Zeros => Mapping::Zero,
            Self::Copies(columns) => match columns[..] {
                [place] => Mapping::Linear(place),
                _ => Mapping::Mirrored(columns),
            },
            Self::Striped {
                chunk,
                copies: 1,
                columns,
            } => Mapping::Striped { chunk, columns },
            Self::Striped {
                chunk,
                copies,
                columns,
            } => Mapping::StripedCopies {
                chunk,
                copies,
                columns,
            },
            Self::Parity {
                chunk,
                first_stripe,
                columns,
            } => Mapping::Parity {
                chunk,
                layout: ParityLayout::LeftSymmetric,
                first_stripe,
                columns,
            },
            // The piece is the first chunk of a stripe of its own.
            Self::PieceOfParity(columns) => Mapping::Parity {
                chunk: length,
                layout: ParityLayout::Last,
                first_stripe: 0,
                columns,
            },
        }
    }

    /// Whether `next` continues this layout after `length` bytes.
    fn continues(&self, length: u64, next: &Self) -> bool {
        match (self, next) {
            (Self::Zeros, Self::Zeros) => true,
            (Self::Copies(columns), Self::Copies(next)) => {
                columns.len() == next.len()
                    && columns.iter().zip(next).all(|places| match places {
                        (Some(place), Some(next)) => {
                            place.member == next.member && place.offset + length == next.offset
                        }
                        (None, None) => true,
                        _ => false,
                    })
            }
            _ => false,
        }
    }

    fn piece(&self, offset: u64) -> Option<Piece<'_>> {
        match self {
            Self::Zeros | Self::Parity { .. } | Self::PieceOfParity(_) => None,
            Self::Copies(columns) => Some(Piece {
                columns,
                offset,
                length: u64::MAX,
            }),
            Self::Striped {
                chunk,
                copies,
                columns,
            } => {
                let (row, column) = divide(offset / chunk, columns.len() / copies);
                let within = offset % chunk;
                Some(Piece {
                    columns: &columns[column * copies..][..*copies],
                    offset: row * chunk + within,
                    length: chunk - within,
                })
            }
        }
    }

    /// Returns the layout of `length` bytes from `offset`, and the number of bytes that
    /// it is for. This is less than `length` if the range starts inside a stripe.
    fn cut(&self, offset: u64, length: u64) -> Result<(u64, Self), OutOfMemory> {
        let whole = match self {
            Self::Zeros => Self::Zeros,
            Self::Copies(columns) => Self::Copies(moved(columns, offset)?),
            Self::PieceOfParity(columns) => Self::PieceOfParity(moved(columns, offset)?),
            Self::Striped {
                chunk,
                copies,
                columns,
            } => {
                let (row, column) = divide(offset / chunk, columns.len() / copies);
                if column != 0 || !offset.is_multiple_of(*chunk) {
                    let within = offset % chunk;
                    let columns = &columns[column * copies..][..*copies];
                    let layout = Self::Copies(moved(columns, row * chunk + within)?);
                    return Ok((length.min(chunk - within), layout));
                }
                Self::Striped {
                    chunk: *chunk,
                    copies: *copies,
                    columns: moved(columns, row * chunk)?,
                }
            }
            Self::Parity {
                chunk,
                first_stripe,
                columns,
            } => {
                let count = columns.len();
                let (row, data) = divide(offset / chunk, count - 1);
                if data != 0 || !offset.is_multiple_of(*chunk) {
                    let (_, turns) = divide(first_stripe + row, count);
                    let parity = count - 1 - turns;
                    let column = (parity + 1 + data) % count;
                    let within = offset % chunk;
                    let others = columns[..column].iter().chain(&columns[column + 1..]);
                    let columns = columns[column..=column].iter().chain(others);
                    let layout = Self::PieceOfParity(moved(columns, row * chunk + within)?);
                    return Ok((length.min(chunk - within), layout));
                }
                Self::Parity {
                    chunk: *chunk,
                    first_stripe: first_stripe + row,
                    columns: moved(columns, row * chunk)?,
                }
            }
        };
        Ok((length, whole))
    }
}
