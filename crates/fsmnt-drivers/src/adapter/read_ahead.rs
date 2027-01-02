//! Large sequential reads for the scan of a table.

mod planned;

pub(crate) use planned::with_planned_reads;

use std::io::{self, Read, Seek, SeekFrom};
use std::mem;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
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

    /// Learns from a read of the whole length.
    fn learn(&mut self, duration: Duration) {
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

/// A part of the source that the reading thread has to read.
struct Request {
    from: SeekFrom,
    /// The thread fills its whole length.
    buffer: Vec<u8>,
}

/// What the reading thread found for a [`Request`].
struct Answer {
    /// The position and the number of bytes.
    result: io::Result<(u64, usize)>,
    buffer: Vec<u8>,
    duration: Duration,
}

/// Answers each request in its order, until nobody can ask any more.
fn serve<R: Read + Seek>(source: &mut R, requests: Receiver<Request>, answers: &Sender<Answer>) {
    for Request { from, mut buffer } in requests {
        let start = Instant::now();
        let result = source
            .seek(from)
            .and_then(|position| Ok((position, read_full(source, &mut buffer)?)));
        let answer = Answer {
            result,
            buffer,
            duration: start.elapsed(),
        };
        if answers.send(answer).is_err() {
            return;
        }
    }
}

/// Calls `scan` with the two sides of a second thread that reads `source`.
fn with_reading_thread<R, T>(
    source: &mut R,
    scan: impl FnOnce(Sender<Request>, Receiver<Answer>) -> T,
) -> T
where
    R: Read + Seek + Send,
{
    thread::scope(|scope| {
        let (requests, received) = mpsc::channel();
        let (sender, answers) = mpsc::channel();
        scope.spawn(move || serve(source, received, &sender));
        // The thread ends when `scan` drops its side of the channel.
        scan(requests, answers)
    })
}

/// Calls `scan` with a reader that reads ahead on a second thread, so that the
/// device works while `scan` looks at the bytes that are already here.
///
/// `table_length` is the number of bytes that `scan` reads in sequence.
pub(crate) fn with_read_ahead<R, T>(
    source: &mut R,
    table_length: u64,
    scan: impl FnOnce(&mut ReadAhead) -> T,
) -> T
where
    R: Read + Seek + Send,
{
    with_reading_thread(source, |requests, answers| {
        scan(&mut ReadAhead {
            requests,
            answers,
            ahead: None,
            spare: Vec::new(),
            window: Vec::new(),
            window_start: 0,
            size: Window::new(table_length),
            left: table_length,
            position: 0,
            direct_end: None,
        })
    })
}

/// The window after the current one.
enum Ahead {
    /// The thread still reads it.
    Pending(u64),
    Ready(u64, Answer),
}

/// The position after a seek to `target`. `None` if the source has to find it.
fn seek_position(position: u64, target: SeekFrom) -> io::Result<Option<u64>> {
    match target {
        SeekFrom::Start(position) => Ok(Some(position)),
        SeekFrom::Current(offset) => position
            .checked_add_signed(offset)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::InvalidInput.into()),
        SeekFrom::End(_) => Ok(None),
    }
}

/// A reader that reads ahead while the caller reads in sequence.
///
/// A scan of a table reads one small record after the other, and each small
/// read of a device costs a system call. A read at another position, for
/// example of an attribute outside the table, goes directly to the source and
/// does not discard the window.
pub(crate) struct ReadAhead {
    requests: Sender<Request>,
    answers: Receiver<Answer>,
    ahead: Option<Ahead>,
    /// A buffer for the next request.
    spare: Vec<u8>,
    window: Vec<u8>,
    window_start: u64,
    size: Window,
    /// The bytes of the table that no window had yet.
    left: u64,
    position: u64,
    /// The end of the last direct read. A read from here is sequential.
    direct_end: Option<u64>,
}

/// The reading thread only ends early if the source panics.
fn no_thread<E>(_: E) -> io::Error {
    io::Error::other("the reading thread ended")
}

impl ReadAhead {
    /// The bytes of the window from the position.
    fn buffered(&self) -> &[u8] {
        self.position
            .checked_sub(self.window_start)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or_default()
    }

    fn window_end(&self) -> u64 {
        self.window_start + to_u64(self.window.len())
    }

    fn ask(&mut self, from: SeekFrom, length: usize) -> io::Result<()> {
        let mut buffer = mem::take(&mut self.spare);
        buffer.resize(length, 0);
        self.requests
            .send(Request { from, buffer })
            .map_err(no_thread)
    }

    /// Waits for the window ahead, if the thread still reads it.
    fn finish_ahead(&mut self) -> io::Result<()> {
        if let Some(Ahead::Pending(start)) = self.ahead {
            self.ahead = Some(Ahead::Ready(start, self.answers.recv().map_err(no_thread)?));
        }
        Ok(())
    }

    /// Asks, and waits for the answer.
    fn read_now(&mut self, from: SeekFrom, length: usize) -> io::Result<Answer> {
        // The answers come in the order of the requests.
        self.finish_ahead()?;
        self.ask(from, length)?;
        self.answers.recv().map_err(no_thread)
    }

    /// Replaces the window by the bytes from the position.
    fn fill(&mut self) -> io::Result<()> {
        let follows = !self.window.is_empty() && self.position == self.window_end();
        self.finish_ahead()?;
        let answer = match self.ahead.take() {
            Some(Ahead::Ready(start, answer)) if start == self.position => answer,
            other => {
                if let Some(Ahead::Ready(_, answer)) = other {
                    self.spare = answer.buffer;
                }
                self.read_now(SeekFrom::Start(self.position), self.size.length)?
            }
        };
        self.spare = mem::replace(&mut self.window, answer.buffer);
        self.window_start = self.position;
        let (_, filled) = answer.result.inspect_err(|_| {
            self.window.clear();
            self.size.shrink();
        })?;
        let is_full = filled == self.window.len();
        self.window.truncate(filled);
        self.left = self.left.saturating_sub(to_u64(filled));
        if is_full && filled == self.size.length {
            self.size.learn(answer.duration);
        }
        // Two windows in sequence show that the caller goes on. After a jump,
        // the next part of the table can be anywhere.
        if follows && is_full && self.left > 0 {
            let length = usize::try_from(self.left)
                .map_or(self.size.length, |left| left.min(self.size.length));
            let end = self.window_end();
            self.ask(SeekFrom::Start(end), length)?;
            self.ahead = Some(Ahead::Pending(end));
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

impl Read for ReadAhead {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_empty() {
            let is_sequential = (!self.window.is_empty() && self.position == self.window_end())
                || self.direct_end == Some(self.position);
            // One bad sector must not take the whole window with it, so an
            // error of the large read leads to the direct read.
            if !is_sequential || self.fill().is_err() {
                let answer = self.read_now(SeekFrom::Start(self.position), buffer.len())?;
                let (_, count) = answer.result?;
                buffer[..count].copy_from_slice(&answer.buffer[..count]);
                self.spare = answer.buffer;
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

impl Seek for ReadAhead {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = match seek_position(self.position, target)? {
            Some(position) => position,
            None => self.read_now(target, 0)?.result?.0,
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

    pub(super) const TABLE: usize = 1024 * 1024;

    /// Counts the reads, and fails each one that includes `bad`.
    pub(super) struct Source {
        pub(super) inner: Cursor<Vec<u8>>,
        pub(super) reads: usize,
        bytes: u64,
        pub(super) bad: Option<u64>,
    }

    impl Read for Source {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.bytes += to_u64(buffer.len());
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

    pub(super) fn source(length: usize) -> Source {
        let bytes = (0..length).map(|index| (index % 251).to_le_bytes()[0]);
        Source {
            inner: Cursor::new(bytes.collect()),
            reads: 0,
            bytes: 0,
            bad: None,
        }
    }

    fn record_at(reader: &mut ReadAhead, position: usize) -> io::Result<[u8; 1024]> {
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
        with_read_ahead(&mut source, to_u64(source_length), |reader| {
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
        assert!(source.reads <= 20, "{} reads", source.reads);
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        for (records, bad) in [(64, 10), (16 * 1024, 9_000)] {
            let length = records * 1024;
            let mut source = source(length);
            source.bad = Some(to_u64(bad * 1024 + 5));
            let failed: Vec<usize> = with_read_ahead(&mut source, to_u64(length), |reader| {
                (0..records)
                    .filter(|record| record_at(reader, record * 1024).is_err())
                    .collect()
            });
            assert_eq!(failed, [bad]);
            // The records before the bad one must not each cost a window.
            let most = 2 * to_u64(length) + to_u64(Window::FIRST);
            assert!(source.bytes < most, "{} bytes", source.bytes);
        }
    }

    fn learn_from(window: &mut Window, latency: Duration, bytes_per_second: f64, reads: u32) {
        for _ in 0..reads {
            let bytes = u32::try_from(window.length).map_or(f64::INFINITY, f64::from);
            window.learn(latency + Duration::from_secs_f64(bytes / bytes_per_second));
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
            noisy.learn(Duration::from_nanos(1));
        }
        learn_from(&mut noisy, Duration::from_millis(1), 4e9, 80);
        assert!(noisy.length >= 8 * 1024 * 1024, "{}", noisy.length);
        // Never longer than the table.
        assert_eq!(chosen_length(Duration::from_millis(1), 4e9, 5000), 5000);
    }
}
