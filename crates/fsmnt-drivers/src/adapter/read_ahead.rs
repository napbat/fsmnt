//! Large sequential reads for the scan of a table.

#[cfg(feature = "ext")]
mod planned;
#[cfg(feature = "ntfs")]
mod sequential;
mod worker;

#[cfg(feature = "ext")]
pub(crate) use planned::with_planned_reads;
#[cfg(feature = "ntfs")]
pub(crate) use sequential::with_read_ahead;

use core::time::Duration;

use fsmnt_parser_core::io::{ErrorKind, ReadAt, SeekFrom, seek_target};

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
    /// The reads since the length is settled.
    settled: u32,
}

impl Window {
    /// The first length only has to be short, so that a small table and a slow
    /// device do not wait for data that nobody needs.
    const FIRST: usize = 256 * 1024;
    /// Below this, a large read has no use beside a direct one.
    const SMALLEST: usize = 4096;
    /// The part of the table that one window can hold. What the caller makes
    /// from the table is much larger than this.
    const SHARE: u64 = 64;
    /// A gain below this is noise, and does not pay for the memory.
    const GAIN: f64 = 1.05;
    /// One slow read can have another reason, such as a second program.
    const MISSES: u32 = 2;
    /// The speed of a device changes, and the first reads can come from a cache.
    /// So after this many reads, a settled length is measured again.
    const SETTLED: u32 = 16;
    /// The longest read that nobody measures. It has most of the gain of a long
    /// one on each device, and a small kernel has the memory for it.
    const UNMEASURED: usize = 1024 * 1024;

    /// `table_length` is the number of bytes that the caller reads in sequence.
    fn new(table_length: u64) -> Self {
        let table = usize::try_from(table_length).unwrap_or(usize::MAX);
        let share = usize::try_from(table_length / Self::SHARE).unwrap_or(usize::MAX);
        let limit = share.max(Self::FIRST).min(table).max(1);
        Self {
            length: Self::FIRST.min(limit),
            limit,
            best: None,
            misses: 0,
            settled: 0,
        }
    }

    /// Learns from a read of the whole length. Without a clock, the reads only
    /// grow to a fixed length.
    fn learn(&mut self, duration: Option<Duration>) {
        let Some(duration) = duration else {
            let limit = self.limit.min(Self::UNMEASURED);
            self.length = self.length.saturating_mul(2).min(limit);
            return;
        };
        if self.misses == Self::MISSES {
            self.settled += 1;
            if self.settled < Self::SETTLED {
                return;
            }
            self.measure_again();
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

    /// Learns from a read that failed. The next one is shorter, so that the
    /// good bytes around a bad sector are not read again and again.
    fn shrink(&mut self) {
        self.length = (self.length / 2).max(Self::SMALLEST).min(self.limit);
        self.measure_again();
    }

    fn measure_again(&mut self) {
        self.best = None;
        self.misses = 0;
        self.settled = 0;
    }
}

/// Returns the position after a seek in `source`.
fn seek_position(
    source: &dyn ReadAt,
    position: u64,
    target: SeekFrom,
) -> fsmnt_parser_core::io::Result<u64> {
    let length = match target {
        SeekFrom::End(_) => source.size()?,
        SeekFrom::Start(_) | SeekFrom::Current(_) => 0,
    };
    seek_target(target, position, length).ok_or_else(|| ErrorKind::InvalidInput.into())
}

fn to_u64(length: usize) -> u64 {
    u64::try_from(length).expect("a buffer length fits u64")
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use fsmnt_parser_core::io::{self, Read, Seek};

    use super::sequential::ReadAhead;
    use super::*;

    pub(super) const TABLE: usize = 1024 * 1024;

    /// Counts the reads, and fails each one that includes `bad`.
    pub(super) struct Source {
        pub(super) inner: Vec<u8>,
        reads: AtomicUsize,
        bytes: AtomicU64,
        pub(super) bad: Option<u64>,
    }

    impl Source {
        pub(super) fn reads(&self) -> usize {
            self.reads.load(Ordering::Relaxed)
        }
    }

    impl ReadAt for Source {
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
            let length = to_u64(buffer.len());
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.bytes.fetch_add(length, Ordering::Relaxed);
            if self
                .bad
                .is_some_and(|bad| (offset..offset + length).contains(&bad))
            {
                return Err(ErrorKind::InvalidData.into());
            }
            self.inner.read_at(offset, buffer)
        }

        fn size(&self) -> io::Result<u64> {
            self.inner.size()
        }
    }

    pub(super) fn source(length: usize) -> Source {
        let bytes = (0..length).map(|index| (index % 251).to_le_bytes()[0]);
        Source {
            inner: bytes.collect(),
            reads: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            bad: None,
        }
    }

    fn record_at(reader: &mut ReadAhead<'_>, position: usize) -> io::Result<[u8; 1024]> {
        let mut record = [0; 1024];
        reader.seek(SeekFrom::Start(to_u64(position)))?;
        reader.read_exact(&mut record)?;
        Ok(record)
    }

    #[test]
    fn sequential_records_take_few_reads_and_other_reads_do_not_disturb_them() {
        let length = 3 * TABLE + 1024;
        let source_length = length;
        let source = source(length);
        let expected = &source.inner;
        with_read_ahead(&source, to_u64(source_length), |reader| {
            for position in (0..length).step_by(1024) {
                let record = record_at(reader, position).expect("a record");
                assert_eq!(record, expected[position..position + 1024]);
                if position == TABLE {
                    let other = record_at(reader, 2 * TABLE + 7).expect("another place");
                    assert_eq!(other, expected[2 * TABLE + 7..2 * TABLE + 7 + 1024]);
                }
            }
            assert_eq!(reader.read(&mut [0; 8]).expect("the end"), 0);
        });
        // The 3073 records take at most one read for each 256 KiB, and a few
        // direct ones.
        assert!(source.reads() <= 20, "{} reads", source.reads());
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        for (records, bad) in [(64, 10), (16 * 1024, 9_000)] {
            let length = records * 1024;
            let mut source = source(length);
            source.bad = Some(to_u64(bad * 1024 + 5));
            let failed: Vec<usize> = with_read_ahead(&source, to_u64(length), |reader| {
                (0..records)
                    .filter(|record| record_at(reader, record * 1024).is_err())
                    .collect()
            });
            assert_eq!(failed, [bad]);
            // The records before the bad one must not each cost a window.
            let most = 2 * to_u64(length) + to_u64(Window::FIRST);
            let bytes = source.bytes.load(Ordering::Relaxed);
            assert!(bytes < most, "{bytes} bytes");
        }
    }

    fn learn_from(window: &mut Window, latency: Duration, bytes_per_second: f64, reads: u32) {
        for _ in 0..reads {
            let bytes = u32::try_from(window.length).map_or(f64::INFINITY, f64::from);
            window.learn(Some(
                latency + Duration::from_secs_f64(bytes / bytes_per_second),
            ));
        }
    }

    /// The length that [`Window`] chooses for a device that transfers
    /// `bytes_per_second`, and needs `latency` for each read.
    fn chosen_length(latency: Duration, bytes_per_second: f64, table_length: u64) -> usize {
        let mut window = Window::new(table_length);
        learn_from(&mut window, latency, bytes_per_second, 40);
        window.length
    }

    #[test]
    fn the_read_length_follows_the_device() {
        let large = 1 << 34;
        let fast = chosen_length(Duration::from_millis(1), 4e9, large);
        let slow = chosen_length(Duration::from_millis(1), 3e7, large);
        assert!(fast >= 16 * 1024 * 1024, "{fast}");
        assert!(slow <= 1024 * 1024, "{slow}");
        // Two reads from a cache at the start.
        let mut noisy = Window::new(large);
        for _ in 0..2 {
            noisy.learn(Some(Duration::from_nanos(1)));
        }
        learn_from(&mut noisy, Duration::from_millis(1), 4e9, 80);
        assert!(noisy.length >= 8 * 1024 * 1024, "{}", noisy.length);
        // Never longer than the table.
        assert_eq!(chosen_length(Duration::from_millis(1), 4e9, 5000), 5000);
    }
}
