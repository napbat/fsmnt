//! Access to any bytes of a source that takes only whole sectors.

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt, WriteAt};
use fsmnt_parser_core::memory::{Spare, try_zeroed};
use thiserror::Error;

use super::clamp;

/// Why a [`SectorReader`] cannot be made.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum SectorError {
    /// The sector size is not a power of two.
    #[error("invalid logical sector size {0}")]
    Size(u32),
    /// The source does not end at the end of a sector.
    #[error("device length {length} is not a multiple of logical sector size {sector_size}")]
    Length {
        /// The length in bytes.
        length: u64,
        /// The sector size in bytes.
        sector_size: u32,
    },
}

impl From<SectorError> for io::Error {
    fn from(error: SectorError) -> Self {
        ErrorKind::InvalidInput.with_error(error)
    }
}

/// Reads and writes any bytes of a source with requests for whole sectors.
///
/// A raw device of Windows, and each device in a kernel, refuses a request whose
/// offset or length is not a multiple of its sector size. A parser reads smaller
/// structures, such as an inode of 256 bytes.
///
/// The whole sectors of a request go straight between the device and the buffer
/// of the caller, without an allocation. For a part of a sector, the reader uses
/// a buffer of its own. It keeps some of them, so the next small read from the
/// same sector needs no request.
///
/// # Writes at the same time
///
/// A write of a part of a sector reads the sector, changes it, and writes it
/// back. The caller must not run two such writes to the same sector at the same
/// time, also if their bytes are different: one of them can be lost.
pub struct SectorReader<S> {
    inner: S,
    length: u64,
    sector_size: u32,
    buffers: Spare<Buffer>,
    /// The number of writes. A buffer from before the last write can be old.
    writes: AtomicUsize,
}

/// The bytes of one sector.
struct Buffer {
    bytes: Vec<u8>,
    /// The offset of the sector, and the number of writes before the read.
    content: Option<(u64, usize)>,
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
    /// Makes a view of the first `length` bytes of `inner`.
    ///
    /// # Errors
    ///
    /// Returns an error if the sector size is not a power of two, or if `length`
    /// is not a multiple of it.
    pub fn new(inner: S, length: u64, sector_size: u32) -> Result<Self, SectorError> {
        if !sector_size.is_power_of_two() {
            return Err(SectorError::Size(sector_size));
        }
        if !length.is_multiple_of(u64::from(sector_size)) {
            return Err(SectorError::Length {
                length,
                sector_size,
            });
        }
        Ok(Self {
            inner,
            length,
            sector_size,
            buffers: Spare::new(),
            writes: AtomicUsize::new(0),
        })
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
            None => Buffer {
                bytes: try_zeroed(self.sector_size as usize)?,
                content: None,
            },
        };
        if buffer.content != content {
            buffer.content = None;
            let result = self.inner.read_exact_at(sector, &mut buffer.bytes);
            if let Err(error) = result {
                self.buffers.put(buffer);
                return Err(error);
            }
            buffer.content = content;
        }
        Ok(buffer)
    }
}

impl<S: ReadAt> ReadAt for SectorReader<S> {
    fn read_at(&self, mut offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let wanted = clamp(output.len(), self.length.saturating_sub(offset));
        let mut output = &mut output[..wanted];
        while !output.is_empty() {
            let count = match self.piece(offset, output.len()) {
                Piece::Whole(count) => {
                    self.inner.read_exact_at(offset, &mut output[..count])?;
                    count
                }
                Piece::Part { sector, start, end } => {
                    let buffer = self.load(sector)?;
                    output[..end - start].copy_from_slice(&buffer.bytes[start..end]);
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

impl<S: WriteAt> WriteAt for SectorReader<S> {
    fn write_at(&self, mut offset: u64, data: &[u8]) -> io::Result<usize> {
        let wanted = clamp(data.len(), self.length.saturating_sub(offset));
        let mut data = &data[..wanted];
        while !data.is_empty() {
            let (count, result) = match self.piece(offset, data.len()) {
                Piece::Whole(count) => (count, self.inner.write_all_at(offset, &data[..count])),
                Piece::Part { sector, start, end } => {
                    let mut buffer = self.load(sector)?;
                    buffer.content = None;
                    buffer.bytes[start..end].copy_from_slice(&data[..end - start]);
                    let result = self.inner.write_all_at(sector, &buffer.bytes);
                    self.buffers.put(buffer);
                    (end - start, result)
                }
            };
            // A write that failed can also have changed the device.
            self.writes.fetch_add(1, Ordering::Release);
            result?;
            offset += count as u64;
            data = &data[count..];
        }
        Ok(wanted)
    }

    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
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

    #[test]
    fn each_write_changes_only_its_bytes() {
        for start in 0..32 {
            for length in 1..=32 - start {
                let reader = reader();
                let mut expected = reader.inner.bytes();
                let mut before = [0; 32];
                // The reader keeps a sector from before the write.
                reader.read_exact_at(1, &mut before[..2]).expect("read");
                expected[start..start + length].fill(0xff);
                let data = alloc::vec![0xff; length];
                reader.write_all_at(start as u64, &data).expect("write");
                assert_eq!(reader.inner.bytes(), expected);
                reader.read_exact_at(1, &mut before[..2]).expect("read");
                assert_eq!(before[..2], expected[1..3]);
            }
        }
    }

    #[test]
    fn a_write_stops_at_the_end() {
        let reader = reader();
        assert_eq!(reader.write_at(30, &[1; 8]).expect("write"), 2);
        assert_eq!(reader.write_at(32, &[1; 8]).expect("write"), 0);
    }

    #[test]
    fn invalid_geometry_is_refused() {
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
