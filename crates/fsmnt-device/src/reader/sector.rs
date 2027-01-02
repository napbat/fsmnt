//! Access to any bytes of a source that takes only whole sectors.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::memory::{Spare, try_zeroed};
use fsmnt_parser_core::sync::LockError;
use thiserror::Error;
use zeroize::Zeroizing;

use super::clamp;

mod writer;

pub use writer::SectorWriter;

/// Why a [`SectorReader`] or a [`SectorWriter`] cannot be made.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum SectorError {
    /// The sector size is not a power of two.
    #[error("invalid logical sector size {0}")]
    Size(u32),
    /// The alignment is not a power of two, or it is more than a sector.
    #[error("invalid alignment {0} of a buffer")]
    Alignment(usize),
    /// The source does not end at the end of a sector.
    #[error("device length {length} is not a multiple of logical sector size {sector_size}")]
    Length {
        /// The length in bytes.
        length: u64,
        /// The sector size in bytes.
        sector_size: u32,
    },
    /// The system gives no lock to a [`SectorWriter`].
    #[error("cannot order the writes: {0}")]
    Lock(#[from] LockError),
}

impl From<SectorError> for io::Error {
    fn from(error: SectorError) -> Self {
        match error {
            SectorError::Lock(error) => error.into(),
            error => ErrorKind::InvalidInput.with_error(error),
        }
    }
}

/// Reads any bytes of a source with requests for whole sectors.
///
/// A raw device of Windows, and each device in a kernel, refuses a request whose
/// offset or length is not a multiple of its sector size. A parser reads smaller
/// structures, such as an inode of 256 bytes.
///
/// Some devices also refuse a buffer at an address that is not aligned. State this
/// with [`with_alignment`](Self::with_alignment).
///
/// The whole sectors of a request go straight between the device and the buffer
/// of the caller, without an allocation. For a part of a sector, the reader uses
/// a buffer of its own. It keeps some of them, so the next small read from the
/// same sector needs no request.
///
/// [`SectorWriter`] also writes.
pub struct SectorReader<S> {
    inner: S,
    length: u64,
    sector_size: u32,
    /// The address of each buffer of `inner` is a multiple of it.
    alignment: usize,
    buffers: Spare<Buffer>,
    /// The number of writes. A buffer from before the last write can be old.
    writes: AtomicUsize,
}

/// The bytes of one sector.
struct Buffer {
    /// The sector, and the bytes that align it.
    memory: Zeroizing<Vec<u8>>,
    /// The place of the sector in `memory`.
    place: Range<usize>,
    /// The offset of the sector, and the number of writes before the read.
    content: Option<(u64, usize)>,
}

impl Buffer {
    fn new(sector_size: usize, alignment: usize) -> io::Result<Self> {
        let memory = Zeroizing::new(try_zeroed(sector_size + alignment - 1)?);
        let start = bytes_before_aligned(&memory, alignment);
        Ok(Self {
            memory,
            place: start..start + sector_size,
            content: None,
        })
    }

    fn sector(&self) -> &[u8] {
        &self.memory[self.place.clone()]
    }

    fn sector_mut(&mut self) -> &mut [u8] {
        &mut self.memory[self.place.clone()]
    }
}

/// Returns how many bytes of `buffer` are before its first aligned address.
fn bytes_before_aligned(buffer: &[u8], alignment: usize) -> usize {
    buffer.as_ptr().addr().wrapping_neg() & (alignment - 1)
}

impl<S> fmt::Debug for SectorReader<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SectorReader")
            .field("length", &self.length)
            .field("sector_size", &self.sector_size)
            .finish_non_exhaustive()
    }
}

impl<S> SectorReader<S> {
    /// Makes a view of the first `length` bytes of `inner`. [`u64::MAX`] is a
    /// length that nobody knows.
    ///
    /// # Errors
    ///
    /// Returns an error if the sector size is not a power of two, or if `length`
    /// is not a multiple of it.
    pub fn new(inner: S, length: u64, sector_size: u32) -> Result<Self, SectorError> {
        if !sector_size.is_power_of_two() {
            return Err(SectorError::Size(sector_size));
        }
        if length != u64::MAX && !length.is_multiple_of(u64::from(sector_size)) {
            return Err(SectorError::Length {
                length,
                sector_size,
            });
        }
        Ok(Self {
            inner,
            length,
            sector_size,
            alignment: 1,
            buffers: Spare::new(),
            writes: AtomicUsize::new(0),
        })
    }

    /// States that `inner` only reads to an address that is a multiple of
    /// `alignment`.
    ///
    /// # Errors
    ///
    /// Returns an error if `alignment` is not a power of two, or if it is more than
    /// the sector size.
    pub fn with_alignment(mut self, alignment: usize) -> Result<Self, SectorError> {
        if !alignment.is_power_of_two() || alignment > self.sector_size as usize {
            return Err(SectorError::Alignment(alignment));
        }
        self.alignment = alignment;
        self.buffers = Spare::new();
        Ok(self)
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Returns the sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Returns the source.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Cuts a request at `offset` for `wanted` bytes to one that needs no buffer,
    /// or to one that stays in its first sector.
    fn piece(&self, offset: u64, wanted: usize) -> Piece {
        let sector = self.sector_size as usize;
        let within = offset % u64::from(self.sector_size);
        if within == 0 && wanted >= sector {
            return Piece::Whole(wanted - wanted % sector);
        }
        let start = clamp(sector, within);
        Piece::Part {
            sector: offset - within,
            start,
            end: start + wanted.min(sector - start),
        }
    }
}

/// A part of a request.
enum Piece {
    /// So many bytes in whole sectors.
    Whole(usize),
    /// The bytes from `start` to `end` of the sector at the offset `sector`.
    Part {
        sector: u64,
        start: usize,
        end: usize,
    },
}

impl<S: ReadAt> SectorReader<S> {
    /// Returns a buffer with the sector at the offset `sector`. Put it back after
    /// use.
    fn load(&self, sector: u64) -> io::Result<Buffer> {
        let content = Some((sector, self.writes.load(Ordering::Acquire)));
        let mut buffer = match self.buffers.take() {
            Some(buffer) => buffer,
            None => Buffer::new(self.sector_size as usize, self.alignment)?,
        };
        if buffer.content != content {
            buffer.content = None;
            let result = self.inner.read_exact_at(sector, buffer.sector_mut());
            if let Err(error) = result {
                self.buffers.put(buffer);
                return Err(error);
            }
            buffer.content = content;
        }
        Ok(buffer)
    }

    /// Reads whole sectors to the start of `output`, and returns the number of bytes.
    fn read_sectors(&self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let before = bytes_before_aligned(output, self.alignment);
        if before == 0 {
            self.inner.read_exact_at(offset, output)?;
            return Ok(output.len());
        }
        // All sectors but the last one also fit at the next aligned address.
        let count = output.len() - self.sector_size as usize;
        if count == 0 {
            let buffer = self.load(offset)?;
            output.copy_from_slice(buffer.sector());
            self.buffers.put(buffer);
            return Ok(output.len());
        }
        self.inner
            .read_exact_at(offset, &mut output[before..before + count])?;
        output.copy_within(before..before + count, 0);
        Ok(count)
    }
}

impl<S: ReadAt> ReadAt for SectorReader<S> {
    fn read_at(&self, mut offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let wanted = clamp(output.len(), self.length.saturating_sub(offset));
        let mut output = &mut output[..wanted];
        while !output.is_empty() {
            let count = match self.piece(offset, output.len()) {
                Piece::Whole(count) => self.read_sectors(offset, &mut output[..count])?,
                Piece::Part { sector, start, end } => {
                    let buffer = self.load(sector)?;
                    output[..end - start].copy_from_slice(&buffer.sector()[start..end]);
                    self.buffers.put(buffer);
                    end - start
                }
            };
            offset += count as u64;
            output = &mut output[count..];
        }
        Ok(wanted)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::test_support::Memory;

    /// A disk of 32 bytes with sectors of 4 bytes.
    fn reader() -> SectorReader<Memory> {
        let bytes: Vec<u8> = (0_u8..32).collect();
        SectorReader::new(Memory::new(&bytes, 4), 32, 4).expect("the geometry is valid")
    }

    #[test]
    fn each_range_reads_as_from_memory() {
        let reader = reader();
        let expected: Vec<u8> = (0_u8..32).collect();
        for start in 0..=33_u64 {
            for length in 0..=33 {
                let mut output = alloc::vec![0; length];
                let count = reader.read_at(start, &mut output).expect("read");
                let from = usize::try_from(start).expect("offset").min(32);
                assert_eq!(output[..count], expected[from..(from + length).min(32)]);
            }
        }
    }

    /// A device that reads only to aligned addresses.
    struct Aligned(Memory);

    impl ReadAt for Aligned {
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
            if bytes_before_aligned(buffer, 4) != 0 {
                return Err(ErrorKind::InvalidInput.into());
            }
            self.0.read_at(offset, buffer)
        }

        fn size(&self) -> io::Result<u64> {
            self.0.size()
        }
    }

    #[test]
    fn a_buffer_at_each_address_gets_its_bytes() {
        let expected: Vec<u8> = (0_u8..32).collect();
        let inner = Aligned(Memory::new(&expected, 4));
        let reader = SectorReader::new(inner, 32, 4)
            .and_then(|reader| reader.with_alignment(4))
            .expect("the geometry is valid");
        for shift in 0..4 {
            for start in 0..32_u8 {
                let from = usize::from(start);
                for length in 0..=32 - from {
                    let mut memory = alloc::vec![0xff; 40];
                    let output = &mut memory[shift..shift + length];
                    reader
                        .read_exact_at(u64::from(start), output)
                        .expect("read");
                    assert_eq!(output, &expected[from..from + length]);
                    assert!(memory[shift + length..].iter().all(|byte| *byte == 0xff));
                }
            }
        }
    }

    #[test]
    fn invalid_geometry_is_refused() {
        for alignment in [0, 3, 8] {
            let error = reader().with_alignment(alignment).err();
            assert_eq!(error, Some(SectorError::Alignment(alignment)));
        }
        let error =
            |length, sector_size| SectorReader::new(Vec::<u8>::new(), length, sector_size).err();
        assert_eq!(error(8, 0), Some(SectorError::Size(0)));
        assert_eq!(error(8, 3), Some(SectorError::Size(3)));
        assert_eq!(
            error(7, 4),
            Some(SectorError::Length {
                length: 7,
                sector_size: 4
            })
        );
    }
}
