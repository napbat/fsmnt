//! Large sequential reads for the scan of a table.

use std::io::{self, Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

/// Finds the length of the large reads from the speed of the source.
///
/// The best length depends on the device, its driver and the system. The reads
/// become longer while that makes them faster.
struct Window {
    length: usize,
    limit: usize,
    /// The best speed up to now in bytes per second, and its length.
    best: Option<(f64, usize)>,
    /// How many lengths in sequence were not faster.
    misses: u32,
}

impl Window {
    /// The first length only has to be short, so that a small table and a slow
    /// device do not wait for data that nobody needs.
    const FIRST: usize = 256 * 1024;
    /// A gain below this is noise, and does not pay for the memory.
    const GAIN: f64 = 1.05;
    /// One slow read can have another reason, such as a second program.
    const MISSES: u32 = 2;

    /// `table_length` is the number of bytes that the caller reads in sequence.
    fn new(table_length: u64) -> Self {
        let limit = usize::try_from(table_length).unwrap_or(usize::MAX).max(1);
        Self {
            length: Self::FIRST.min(limit),
            limit,
            best: None,
            misses: 0,
        }
    }

    /// Learns from a read of the whole length.
    fn learn(&mut self, duration: Duration) {
        if self.misses == Self::MISSES {
            return;
        }
        let bytes = u32::try_from(self.length).map_or(f64::INFINITY, f64::from);
        let speed = bytes / duration.as_secs_f64().max(f64::MIN_POSITIVE);
        match self.best {
            Some((best, length)) if speed < best * Self::GAIN => {
                self.misses += 1;
                if self.misses == Self::MISSES {
                    self.length = length;
                    return;
                }
            }
            _ => {
                self.best = Some((speed, self.length));
                self.misses = 0;
            }
        }
        self.length = self.length.saturating_mul(2).min(self.limit);
    }
}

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
    size: Window,
    position: u64,
    /// The end of the last direct read. A read from here is sequential.
    direct_end: Option<u64>,
}

impl<'r, R: Read + Seek> ReadAhead<'r, R> {
    /// `table_length` is the number of bytes that the caller reads in sequence.
    pub(crate) fn new(source: &'r mut R, table_length: u64) -> Self {
        Self {
            source,
            window: Vec::new(),
            window_start: 0,
            size: Window::new(table_length),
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
        let length = self.size.length;
        self.window.resize(length, 0);
        let start = Instant::now();
        self.window_start = self.position;
        let filled = self
            .source
            .seek(SeekFrom::Start(self.position))
            .and_then(|_| read_full(self.source, &mut self.window));
        self.window.truncate(*filled.as_ref().unwrap_or(&0));
        if filled? == length {
            self.size.learn(start.elapsed());
        }
        Ok(())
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

    const TABLE: usize = 1024 * 1024;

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
        let length = 3 * TABLE + 1024;
        let source_length = length;
        let mut source = source(length);
        let expected = source.inner.get_ref().clone();
        let mut reader = ReadAhead::new(&mut source, to_u64(source_length));
        for position in (0..length).step_by(1024) {
            let record = record_at(&mut reader, position).expect("a record");
            assert_eq!(record, expected[position..position + 1024]);
            if position == TABLE {
                let other = record_at(&mut reader, 2 * TABLE + 7).expect("another place");
                assert_eq!(other, expected[2 * TABLE + 7..2 * TABLE + 7 + 1024]);
            }
        }
        assert_eq!(reader.read(&mut [0; 8]).expect("the end"), 0);
        // The 3073 records take at most one read for each 256 KiB, and a few
        // direct ones.
        assert!(source.reads <= 20, "{} reads", source.reads);
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        let source_length = 64 * 1024;
        let mut source = source(source_length);
        source.bad = Some(10 * 1024 + 5);
        let mut reader = ReadAhead::new(&mut source, to_u64(source_length));
        let failed: Vec<usize> = (0..64)
            .filter(|record| record_at(&mut reader, record * 1024).is_err())
            .collect();
        assert_eq!(failed, [10]);
    }

    /// The length that [`Window`] chooses for a device that transfers
    /// `bytes_per_second`, and needs `latency` for each read.
    fn chosen_length(latency: Duration, bytes_per_second: f64, table_length: u64) -> usize {
        let mut window = Window::new(table_length);
        for _ in 0..40 {
            let bytes = u32::try_from(window.length).map_or(f64::INFINITY, f64::from);
            window.learn(latency + Duration::from_secs_f64(bytes / bytes_per_second));
        }
        window.length
    }

    #[test]
    fn the_read_length_follows_the_device() {
        let large = 1 << 34;
        let fast = chosen_length(Duration::from_millis(1), 4e9, large);
        let slow = chosen_length(Duration::from_millis(1), 3e7, large);
        assert!(fast >= 16 * 1024 * 1024, "{fast}");
        assert!(slow <= 1024 * 1024, "{slow}");
        // Never longer than the table.
        assert_eq!(chosen_length(Duration::from_millis(1), 4e9, 5000), 5000);
    }
}
