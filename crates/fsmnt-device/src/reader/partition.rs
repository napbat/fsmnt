//! Offset-adjusted access to a partition within a disk.

use std::io::Result;

use nostdio::{Read, Seek, SeekFrom, Write};

fn invalid_input(reason: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, reason)
}

/// A reader that provides access to a partition within a larger disk.
///
/// This wraps an underlying reader and adjusts all seek/read operations to
/// be relative to the partition's start offset. It also writes, when the
/// underlying reader does.
///
/// The inner reader `S` can be either a borrowed reference (`&mut R`) or an
/// owned value (`R`), making this type usable for both temporary partition
/// views and owned filesystem construction.
pub struct PartitionReader<S> {
    inner: S,
    /// Absolute offset of the partition start on the disk.
    base_offset: u64,
    /// Size of the partition in bytes.
    size: u64,
    /// Current position within the partition (relative to `base_offset`).
    position: u64,
    /// Last absolute position that the inner reader was seeked to.
    /// Used to skip redundant seek syscalls on sequential reads.
    inner_position: Option<u64>,
}

impl<S> std::fmt::Debug for PartitionReader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartitionReader")
            .field("base_offset", &self.base_offset)
            .field("size", &self.size)
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl<S: Read + Seek> PartitionReader<S> {
    /// Create a new partition reader.
    ///
    /// - `reader` — the underlying disk reader (owned or borrowed).
    /// - `base_offset` — absolute byte offset where the partition starts.
    /// - `size` — size of the partition in bytes (use `u64::MAX` for
    ///   unbounded).
    pub fn new(reader: S, base_offset: u64, size: u64) -> Self {
        Self {
            inner: reader,
            base_offset,
            size,
            position: 0,
            inner_position: None,
        }
    }

    /// Absolute byte offset where the partition starts on the disk.
    #[must_use]
    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Size of the partition in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Current position within the partition.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position
    }

    /// Consume and return the underlying reader.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Read + Seek> PartitionReader<S> {
    /// Move the inner reader to the current position, and return how many of
    /// `wanted` bytes the partition has from there.
    fn seek_inner(&mut self, wanted: usize) -> Result<usize> {
        let remaining = self.size.saturating_sub(self.position);
        let available = usize::try_from(remaining).map_or(wanted, |left| left.min(wanted));
        let start = self
            .base_offset
            .checked_add(self.position)
            .ok_or_else(|| invalid_input("absolute partition position overflow"))?;
        // Only seek the inner reader when necessary (skip for sequential
        // access).
        if available > 0 && self.inner_position != Some(start) {
            self.inner.seek(SeekFrom::Start(start))?;
            self.inner_position = Some(start);
        }
        Ok(available)
    }

    /// Record how far a read or a write moved the inner reader.
    fn finish(&mut self, result: Result<usize>) -> Result<usize> {
        // A failed call can leave the inner reader anywhere.
        self.inner_position = None;
        let count = result?;
        let moved = u64::try_from(count).map_err(|_| invalid_input("length exceeds u64"))?;
        self.position = self
            .position
            .checked_add(moved)
            .ok_or_else(|| invalid_input("partition position overflow"))?;
        self.inner_position = self.base_offset.checked_add(self.position);
        Ok(count)
    }
}

impl<S: Read + Seek> Read for PartitionReader<S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let available = self.seek_inner(buf.len())?;
        if available == 0 {
            return Ok(0);
        }
        let result = self.inner.read(&mut buf[..available]);
        self.finish(result)
    }
}

impl<S: Read + Write + Seek> Write for PartitionReader<S> {
    /// Writes only inside the partition. At its end, this returns zero.
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let available = self.seek_inner(buf.len())?;
        if available == 0 {
            return Ok(0);
        }
        let result = self.inner.write(&buf[..available]);
        self.finish(result)
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }
}

impl<S: Read + Seek> Seek for PartitionReader<S> {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
        let new_pos = match pos {
            SeekFrom::Start(offset) => {
                i64::try_from(offset).map_err(|_| invalid_input("seek offset too large"))?
            }
            SeekFrom::End(offset) => {
                let size = i64::try_from(self.size)
                    .map_err(|_| invalid_input("partition size too large for seek"))?;
                size.checked_add(offset)
                    .ok_or_else(|| invalid_input("seek offset overflow"))?
            }
            SeekFrom::Current(offset) => {
                let pos = i64::try_from(self.position)
                    .map_err(|_| invalid_input("current position too large for seek"))?;
                pos.checked_add(offset)
                    .ok_or_else(|| invalid_input("seek offset overflow"))?
            }
        };

        if new_pos < 0 {
            return Err(invalid_input("seek to negative position"));
        }

        self.position =
            u64::try_from(new_pos).map_err(|_| invalid_input("seek position does not fit u64"))?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_within_partition_window() {
        let data: Vec<u8> = (0..100).collect();
        let mut cursor = Cursor::new(data);

        // Partition from offset 20, size 30.
        let mut reader = PartitionReader::new(&mut cursor, 20, 30);

        let mut buf = [0u8; 10];
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(&buf, &[20, 21, 22, 23, 24, 25, 26, 27, 28, 29]);
    }

    #[test]
    fn seek_is_partition_relative() {
        let data: Vec<u8> = (0..100).collect();
        let mut cursor = Cursor::new(data);

        let mut reader = PartitionReader::new(&mut cursor, 20, 30);

        reader.seek(SeekFrom::Start(5)).unwrap();

        let mut buf = [0u8; 5];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, &[25, 26, 27, 28, 29]);
    }

    #[test]
    fn read_is_clamped_to_partition_size() {
        let data: Vec<u8> = (0..100).collect();
        let mut cursor = Cursor::new(data);

        // Partition from offset 90, size 10 (ends at 100).
        let mut reader = PartitionReader::new(&mut cursor, 90, 10);

        let mut buf = [0u8; 20]; // Try to read more than available.
        let n = reader.read(&mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(&buf[..10], &[90, 91, 92, 93, 94, 95, 96, 97, 98, 99]);
    }

    #[test]
    fn owned_reader_round_trips() {
        let data: Vec<u8> = (0..100).collect();
        let cursor = Cursor::new(data);

        let mut reader = PartitionReader::new(cursor, 10, 50);

        let mut buf = [0u8; 5];
        reader.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, &[10, 11, 12, 13, 14]);

        let _inner = reader.into_inner();
    }

    #[test]
    fn negative_seek_is_rejected() {
        let cursor = Cursor::new(vec![0u8; 10]);
        let mut reader = PartitionReader::new(cursor, 0, 10);
        assert!(reader.seek(SeekFrom::Current(-1)).is_err());
    }

    #[test]
    fn writes_stay_inside_the_partition() {
        let mut disk = Cursor::new(vec![0_u8; 100]);
        let mut partition = PartitionReader::new(&mut disk, 90, 5);
        partition.seek(SeekFrom::Start(3)).unwrap();
        assert_eq!(partition.write(b"abcd").unwrap(), 2);
        assert_eq!(partition.write(b"cd").unwrap(), 0);

        partition.seek(SeekFrom::Start(3)).unwrap();
        let mut read = [0; 2];
        partition.read_exact(&mut read).unwrap();
        assert_eq!(&read, b"ab");
        assert_eq!(disk.get_ref()[92..96], [0, b'a', b'b', 0]);
    }
}
