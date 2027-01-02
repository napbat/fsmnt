//! Access to one partition of a disk.

use core::fmt;

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};

use super::{RangeError, clamp};

/// The bytes of a partition on a larger disk.
///
/// Each offset counts from the start of the partition. The source `S` can be a
/// reference to the disk or a value.
pub struct PartitionReader<S> {
    inner: S,
    base_offset: u64,
    length: u64,
}

impl<S> fmt::Debug for PartitionReader<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionReader")
            .field("base_offset", &self.base_offset)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl<S> PartitionReader<S> {
    /// Makes the view of `length` bytes from `base_offset` on the disk. A length
    /// of `u64::MAX` means that the end is unknown.
    pub const fn new(inner: S, base_offset: u64, length: u64) -> Self {
        Self {
            inner,
            base_offset,
            length,
        }
    }

    /// Returns the offset on the disk at which the partition starts.
    #[must_use]
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Returns the length of the partition in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Returns the disk.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Returns where `offset` is on the disk, and how many of `wanted` bytes the
    /// partition has from there.
    fn locate(&self, offset: u64, wanted: usize) -> Result<Option<(u64, usize)>> {
        let available = clamp(wanted, self.length.saturating_sub(offset));
        if available == 0 {
            return Ok(None);
        }
        let start = self.base_offset.checked_add(offset);
        Ok(Some((start.ok_or(RangeError::Overflow)?, available)))
    }
}

impl<S: ReadAt> ReadAt for PartitionReader<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        match self.locate(offset, buffer.len())? {
            Some((start, available)) => self.inner.read_at(start, &mut buffer[..available]),
            None => Ok(0),
        }
    }

    fn size(&self) -> Result<u64> {
        Ok(self.length)
    }
}

/// Writes only inside the partition. At its end, a write returns zero.
impl<S: WriteAt> WriteAt for PartitionReader<S> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        match self.locate(offset, data.len())? {
            Some((start, available)) => self.inner.write_at(start, &data[..available]),
            None => Ok(0),
        }
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use fsmnt_parser_core::io::ErrorKind;
    use fsmnt_parser_core::io_error_kind;

    use super::*;
    use crate::reader::test_support::Memory;

    #[test]
    fn a_read_stays_inside_the_partition() {
        let disk: Vec<u8> = (0..100).collect();
        let partition = PartitionReader::new(&disk, 20, 30);
        let mut bytes = [0; 10];
        for (offset, count) in [(0, 10), (5, 10), (25, 5), (30, 0), (u64::MAX, 0)] {
            assert_eq!(partition.read_at(offset, &mut bytes).expect("read"), count);
            if let Some(first) = bytes[..count].first() {
                assert_eq!(u64::from(*first), 20 + offset);
            }
        }
        assert_eq!(partition.size().expect("size"), 30);
    }

    #[test]
    fn an_offset_past_64_bits_is_an_error() {
        let partition = PartitionReader::new([0_u8; 4].as_slice().to_vec(), 2, u64::MAX);
        let error = partition
            .read_at(u64::MAX - 1, &mut [0; 1])
            .expect_err("no such offset");
        assert_eq!(io_error_kind(&error), ErrorKind::InvalidInput);
        #[cfg(feature = "std")]
        assert_eq!(
            error.get_ref().and_then(|cause| cause.downcast_ref()),
            Some(&RangeError::Overflow)
        );
    }

    #[test]
    fn a_write_stays_inside_the_partition() {
        let disk = Memory::new(&[0; 100], 1);
        let partition = PartitionReader::new(&disk, 90, 5);
        assert_eq!(partition.write_at(3, b"abcd").expect("write"), 2);
        assert_eq!(partition.write_at(5, b"cd").expect("write"), 0);
        let error = partition.write_all_at(3, b"abcd").expect_err("no space");
        assert_eq!(io_error_kind(&error), ErrorKind::WriteZero);
        assert_eq!(disk.bytes()[92..96], [0, b'a', b'b', 0]);
    }
}
