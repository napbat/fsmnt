//! Large sequential reads for the scan of a table.

use std::io::{self, Read, Seek, SeekFrom};

/// Bytes of the first large read. Each one after it has twice the length of the
/// one before, so a small table does not cost a long read.
const FIRST_WINDOW: usize = 1024 * 1024;
/// Bytes of the longest read.
const LAST_WINDOW: usize = 16 * 1024 * 1024;

/// A reader that reads ahead while the caller reads in sequence.
///
/// A scan of a table reads one small record after the other, and each small
/// read of a device costs a system call. A read at another position, for
/// example of an attribute outside the table, goes directly to the source and
/// does not discard the window.
pub(crate) struct ReadAhead<'r, R> {
    source: &'r mut R,
    window: Vec<u8>,
    window_start: u64,
    next_length: usize,
    position: u64,
    /// The end of the last direct read. A read from here is sequential.
    direct_end: Option<u64>,
}

impl<'r, R: Read + Seek> ReadAhead<'r, R> {
    pub(crate) fn new(source: &'r mut R) -> Self {
        Self {
            source,
            window: Vec::new(),
            window_start: 0,
            next_length: FIRST_WINDOW,
            position: 0,
            direct_end: None,
        }
    }

    /// The bytes of the window from the position.
    fn buffered(&self) -> &[u8] {
        self.position
            .checked_sub(self.window_start)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or_default()
    }

    /// Replaces the window by the bytes from the position.
    fn fill(&mut self) -> io::Result<()> {
        self.window.resize(self.next_length, 0);
        self.next_length = (self.next_length * 2).min(LAST_WINDOW);
        self.window_start = self.position;
        let filled = self
            .source
            .seek(SeekFrom::Start(self.position))
            .and_then(|_| read_full(self.source, &mut self.window));
        self.window.truncate(*filled.as_ref().unwrap_or(&0));
        filled.map(drop)
    }
}

/// Reads until `buffer` is full or the source ends.
fn read_full(source: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

impl<R: Read + Seek> Read for ReadAhead<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_empty() {
            let window_end = self.window_start + to_u64(self.window.len());
            let is_sequential = (!self.window.is_empty() && self.position == window_end)
                || self.direct_end == Some(self.position);
            // One bad sector must not take the whole window with it, so an
            // error of the large read leads to the direct read.
            if !is_sequential || self.fill().is_err() {
                self.source.seek(SeekFrom::Start(self.position))?;
                let count = self.source.read(buffer)?;
                self.position += to_u64(count);
                self.direct_end = Some(self.position);
                return Ok(count);
            }
        }
        let buffered = self.buffered();
        let count = buffered.len().min(buffer.len());
        buffer[..count].copy_from_slice(&buffered[..count]);
        self.position += to_u64(count);
        Ok(count)
    }
}

impl<R: Read + Seek> Seek for ReadAhead<'_, R> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = match target {
            SeekFrom::Start(position) => position,
            SeekFrom::Current(offset) => self
                .position
                .checked_add_signed(offset)
                .ok_or(io::ErrorKind::InvalidInput)?,
            SeekFrom::End(_) => self.source.seek(target)?,
        };
        Ok(self.position)
    }
}

fn to_u64(length: usize) -> u64 {
    u64::try_from(length).expect("a buffer length fits u64")
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind};

    use super::*;

    /// Counts the reads, and fails each one that includes `bad`.
    struct Source {
        inner: Cursor<Vec<u8>>,
        reads: usize,
        bad: Option<u64>,
    }

    impl Read for Source {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            let start = self.inner.position();
            let end = start + to_u64(buffer.len());
            if self.bad.is_some_and(|bad| (start..end).contains(&bad)) {
                return Err(ErrorKind::InvalidData.into());
            }
            self.inner.read(buffer)
        }
    }

    impl Seek for Source {
        fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
            self.inner.seek(target)
        }
    }

    fn source(length: usize) -> Source {
        let bytes = (0..length).map(|index| (index % 251).to_le_bytes()[0]);
        Source {
            inner: Cursor::new(bytes.collect()),
            reads: 0,
            bad: None,
        }
    }

    fn record_at(reader: &mut ReadAhead<'_, Source>, position: usize) -> io::Result<[u8; 1024]> {
        let mut record = [0; 1024];
        reader.seek(SeekFrom::Start(to_u64(position)))?;
        reader.read_exact(&mut record)?;
        Ok(record)
    }

    #[test]
    fn sequential_records_take_few_reads_and_other_reads_do_not_disturb_them() {
        let length = 3 * FIRST_WINDOW + 1024;
        let mut source = source(length);
        let expected = source.inner.get_ref().clone();
        let mut reader = ReadAhead::new(&mut source);
        for position in (0..length).step_by(1024) {
            let record = record_at(&mut reader, position).expect("a record");
            assert_eq!(record, expected[position..position + 1024]);
            if position == FIRST_WINDOW {
                let other = record_at(&mut reader, 2 * FIRST_WINDOW + 7).expect("another place");
                assert_eq!(
                    other,
                    expected[2 * FIRST_WINDOW + 7..2 * FIRST_WINDOW + 7 + 1024]
                );
            }
        }
        assert_eq!(reader.read(&mut [0; 8]).expect("the end"), 0);
        // One direct read at the start, one at the other place, two windows,
        // and the reads that find the end.
        assert!(source.reads <= 8, "{} reads", source.reads);
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        let mut source = source(64 * 1024);
        source.bad = Some(10 * 1024 + 5);
        let mut reader = ReadAhead::new(&mut source);
        let failed: Vec<usize> = (0..64)
            .filter(|record| record_at(&mut reader, record * 1024).is_err())
            .collect();
        assert_eq!(failed, [10]);
    }
}
