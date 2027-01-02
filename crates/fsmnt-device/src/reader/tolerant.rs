//! Best-effort reads over damaged or truncated media.
//!
//! A filesystem parser asks for exact byte ranges and gives up on the first
//! read that cannot be satisfied — which turns a dump that ends 100 MB
//! early, or a drive with a handful of bad sectors, into a volume where
//! whole files (or the directory tree) are "unreadable" even though nearly
//! all their bytes are right there. [`TolerantReader`] substitutes zeros for
//! the bytes it cannot get — past the source's end, in a sector that fails
//! to read, or in front of a medium that begins inside its own filesystem
//! ([`LeadingGapReader`]) — so the parser keeps going and the caller can
//! copy out what exists. Every substitution is counted in
//! [`ReadSubstitutions`], because zeros are not data and a report must say
//! how many there were, and the three reasons are counted apart because a
//! short dump, a failing drive and an acquisition that started late are
//! three different things to have to write down.
//!
//! This is opt-in: substituted zeros can look like an empty file or a
//! zeroed directory block, and the default open would rather fail loudly.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Deref;

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::OutOfMemory;
use spin::Mutex;
use tracing::{debug, trace};

use super::clamp;

/// Granularity at which a failing read is written off as zeros: one
/// sector, so a bad-sector error costs 512 bytes, not the whole request.
const ERROR_ZERO_FILL_GRANULE: usize = 512;

/// What a [`TolerantReader`] substituted, as *distinct* byte ranges.
///
/// Filesystems re-read the same blocks many times over the life of a mount
/// (a whole-file read behind every chunk, directory blocks on every lookup),
/// so a per-read tally would say "gigabytes of zeros" about a 100 MB gap.
/// The ranges are coalesced instead: the totals are the bytes of the media
/// that were asked for and were not there, each counted once.
///
/// The reader and whoever reports at the end share it, since the reader is moved
/// into the filesystem driver. The caller selects how: see
/// [`TolerantReader::with_stats`].
#[derive(Debug, Default)]
pub struct ReadSubstitutions {
    counts: Mutex<Counts>,
}

#[derive(Debug, Default)]
struct Counts {
    /// Coalesced `start..end` ranges served as zeros because they lie past
    /// the end of the source.
    missing: Ranges,
    /// Coalesced ranges served as zeros because the source reported an I/O
    /// error.
    errored: Ranges,
    /// Coalesced ranges served as zeros because they lie *before* the first
    /// byte the medium carries — the acquisition began inside the
    /// filesystem, so these bytes were never captured.
    absent: Ranges,
    /// Number of I/O errors that were absorbed (every occurrence, since a
    /// sector that fails on every read is still one bad sector but the
    /// count says how often it was hit).
    read_errors: u64,
}

/// Half-open byte ranges in their order. No two of them overlap or touch.
#[derive(Debug, Default)]
struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    /// Adds `start..end`, and puts it together with each range that it touches.
    fn add(&mut self, start: u64, end: u64) -> Result<(), OutOfMemory> {
        if end <= start {
            return Ok(());
        }
        let first = self.0.partition_point(|range| range.1 < start);
        let after = self.0.partition_point(|range| range.0 <= end);
        if first == after {
            self.0.try_reserve(1)?;
            self.0.insert(first, (start, end));
        } else {
            self.0[first] = (start.min(self.0[first].0), end.max(self.0[after - 1].1));
            self.0.drain(first + 1..after);
        }
        Ok(())
    }

    /// Total bytes covered.
    fn total(&self) -> u64 {
        self.0.iter().map(|(start, end)| end - start).sum()
    }
}

impl ReadSubstitutions {
    /// Distinct bytes past the end of the source that were served as zeros.
    #[must_use]
    pub fn missing_bytes(&self) -> u64 {
        self.counts.lock().missing.total()
    }

    /// Distinct bytes served as zeros because the source failed to read them.
    #[must_use]
    pub fn errored_bytes(&self) -> u64 {
        self.counts.lock().errored.total()
    }

    /// Distinct bytes served as zeros because they lie in front of the
    /// medium: the filesystem began before the acquisition did, so those
    /// bytes — and whatever metadata or file content lived in them — were
    /// never captured.
    ///
    /// Kept apart from [`missing_bytes`](Self::missing_bytes) and
    /// [`errored_bytes`](Self::errored_bytes) because the cause is
    /// different in kind: nothing here is damaged and nothing failed, the
    /// evidence simply starts later than the volume does.
    #[must_use]
    pub fn absent_bytes(&self) -> u64 {
        self.counts.lock().absent.total()
    }

    /// I/O errors that were absorbed.
    #[must_use]
    pub fn read_errors(&self) -> u64 {
        self.counts.lock().read_errors
    }

    /// Whether anything at all was substituted.
    #[must_use]
    pub fn any(&self) -> bool {
        self.counts.lock().any()
    }

    /// Counts the range, and returns whether it is the first one.
    fn record(&self, why: Substituted, start: u64, end: u64) -> Result<bool, OutOfMemory> {
        let mut counts = self.counts.lock();
        let is_first = !counts.any();
        let ranges = match why {
            Substituted::Missing => &mut counts.missing,
            Substituted::Errored => &mut counts.errored,
            Substituted::Absent => &mut counts.absent,
        };
        ranges.add(start, end)?;
        Ok(is_first)
    }
}

impl Counts {
    const fn any(&self) -> bool {
        !(self.missing.0.is_empty() && self.errored.0.is_empty() && self.absent.0.is_empty())
    }
}

/// Why a range was zero-filled; selects the counter it is charged to.
#[derive(Clone, Copy)]
enum Substituted {
    /// Past the source's real end.
    Missing,
    /// The source returned an I/O error.
    Errored,
    /// In front of the first byte the medium carries.
    Absent,
}

impl Substituted {
    /// Phrase naming this reason in a log record.
    const fn reason(self) -> &'static str {
        match self {
            Self::Missing => "past the end of the source",
            Self::Errored => "the source failed to read the sector",
            Self::Absent => "before the start of the medium",
        }
    }
}

/// Reads zeros where its source has no bytes.
///
/// The reader presents `length` bytes: reads beyond the source's actual end
/// (up to `length`) return zeros, and a read the source fails with an I/O
/// error returns zeros for one sector and moves on. Reads at or beyond
/// `length` return 0 bytes like any end of file.
///
/// A read that fails because the system has no memory is not a defect of the
/// source, so it stays an error. The same is true if there is no memory to count
/// the zeros.
pub struct TolerantReader<R, S = Arc<ReadSubstitutions>> {
    inner: R,
    /// Where the source actually ends.
    inner_len: u64,
    /// Where this reader claims to end (≥ `inner_len`).
    length: u64,
    /// The bytes at the start that the caller knows to be absent.
    absent_head: u64,
    stats: S,
}

impl<R, S> fmt::Debug for TolerantReader<R, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TolerantReader")
            .field("inner_len", &self.inner_len)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<R: ReadAt> TolerantReader<R> {
    /// Wrap `inner`, presenting at least `declared_length` bytes.
    ///
    /// `declared_length` is what the caller believes the media should hold
    /// (a partition's extent, a filesystem's own size); if the source is
    /// longer, its real length is used. Substitution counts are shared
    /// through the returned [`ReadSubstitutions`].
    ///
    /// This needs the feature `std`, because an [`Arc`] stops the program when
    /// there is no memory for it. [`with_stats`](Self::with_stats) makes no
    /// allocation.
    ///
    /// # Errors
    ///
    /// Returns an error if the source's length cannot be determined.
    pub fn new(inner: R, declared_length: u64) -> io::Result<(Self, Arc<ReadSubstitutions>)> {
        let stats = Arc::new(ReadSubstitutions::default());
        let reader = Self::with_stats(inner, declared_length, Arc::clone(&stats))?;
        Ok((reader, stats))
    }
}

impl<R: ReadAt, S: Deref<Target = ReadSubstitutions>> TolerantReader<R, S> {
    /// Wrap `inner`, presenting at least `declared_length` bytes, and charge
    /// substitutions to `stats`.
    ///
    /// `stats` is a reference, a `Box` or an [`Arc`]. Several readers (the
    /// members of a multi-device filesystem, say) can report one total.
    ///
    /// # Errors
    ///
    /// Returns an error if the source's length cannot be determined.
    pub fn with_stats(inner: R, declared_length: u64, stats: S) -> io::Result<Self> {
        let inner_len = inner.size()?;
        Ok(Self {
            inner,
            inner_len,
            length: declared_length.max(inner_len),
            absent_head: 0,
            stats,
        })
    }

    /// Tells that the source does not have its first `length` bytes, as a
    /// [`LeadingGapReader`](crate::LeadingGapReader) does. They read as zeros
    /// without a request to the source.
    ///
    /// With the feature `std`, the reader also finds the gap by itself: the
    /// error of the source carries an [`AbsentHead`](crate::AbsentHead).
    #[must_use]
    pub const fn with_absent_head(mut self, length: u64) -> Self {
        self.absent_head = length;
        self
    }

    /// The length this reader presents.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.length
    }

    /// Whether the reader presents no bytes at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Bytes past the source's real end that this reader zero-fills.
    #[must_use]
    pub const fn missing_tail(&self) -> u64 {
        self.length - self.inner_len
    }

    fn zero_fill(
        &self,
        offset: u64,
        buffer: &mut [u8],
        why: Substituted,
    ) -> Result<usize, OutOfMemory> {
        let (len, reason) = (buffer.len(), why.reason());
        if self.stats.record(why, offset, offset + len as u64)? {
            debug!(
                offset,
                len,
                reason,
                "best-effort reads are now serving zeros for bytes the source cannot give"
            );
        }
        trace!(offset, len, reason, "substituted zeros");
        buffer.fill(0);
        Ok(len)
    }
}

/// How many of `wanted` bytes at `offset` lie in the first `absent_head` bytes.
///
/// The whole head is known to be missing, so unlike a bad sector there is
/// nothing to rediscover 512 bytes at a time: everything up to the end of the
/// gap can be written off in one substitution.
fn absent_prefix(absent_head: u64, offset: u64, wanted: usize) -> Option<usize> {
    let absent = absent_head.checked_sub(offset)?;
    (absent > 0).then(|| clamp(wanted, absent))
}

impl<R, S> ReadAt for TolerantReader<R, S>
where
    R: ReadAt,
    S: Deref<Target = ReadSubstitutions> + Send + Sync,
{
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let wanted = clamp(buffer.len(), self.length.saturating_sub(offset));
        let buffer = &mut buffer[..wanted];
        if buffer.is_empty() {
            return Ok(0);
        }

        // Entirely past the source: zeros up to the declared length.
        if offset >= self.inner_len {
            return Ok(self.zero_fill(offset, buffer, Substituted::Missing)?);
        }
        if let Some(count) = absent_prefix(self.absent_head, offset, wanted) {
            return Ok(self.zero_fill(offset, &mut buffer[..count], Substituted::Absent)?);
        }

        // Within the source: read what is there, never crossing its end in
        // one call so the tail is served by the branch above.
        let wanted = clamp(wanted, self.inner_len - offset);
        let buffer = &mut buffer[..wanted];
        let error = match self.inner.read_at(offset, buffer) {
            // The source is shorter than it said. Treat like the tail.
            Ok(0) => return Ok(self.zero_fill(offset, buffer, Substituted::Missing)?),
            Ok(count) => return Ok(count),
            Err(error) => error,
        };
        // The caller repeats an interrupted read.
        if matches!(
            io_error_kind(&error),
            ErrorKind::Interrupted | ErrorKind::OutOfMemory
        ) {
            return Err(error);
        }
        // Bytes in front of the medium were never acquired, which is not a defect
        // of the source; they get their own bucket so the report can say the
        // acquisition started late rather than that the drive is failing.
        #[cfg(feature = "std")]
        if let Some(head) = crate::AbsentHead::in_error(&error)
            && let Some(count) = absent_prefix(head.gap(), offset, wanted)
        {
            return Ok(self.zero_fill(offset, &mut buffer[..count], Substituted::Absent)?);
        }
        // Write off one sector (bounded by the request) as zeros and let the
        // caller continue past the bad spot.
        debug!(offset, %error, "the source failed a read");
        let count = wanted.min(ERROR_ZERO_FILL_GRANULE);
        let count = self.zero_fill(offset, &mut buffer[..count], Substituted::Errored)?;
        self.stats.counts.lock().read_errors += 1;
        Ok(count)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.length)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn read_all(reader: &impl ReadAt) -> Vec<u8> {
        let length = usize::try_from(reader.size().expect("size")).expect("length");
        let mut bytes = vec![0xff; length];
        reader.read_exact_at(0, &mut bytes).expect("read");
        assert_eq!(reader.read_at(length as u64, &mut [0]).expect("end"), 0);
        bytes
    }

    #[test]
    fn reads_past_the_source_end_are_zeros_and_counted() {
        let stats = ReadSubstitutions::default();
        let reader = TolerantReader::with_stats(vec![7_u8; 1000], 1600, &stats).expect("size");
        assert_eq!((reader.len(), reader.missing_tail()), (1600, 600));

        let mut bytes = [0xff; 300];
        reader.read_exact_at(900, &mut bytes).expect("read");
        assert_eq!(bytes[..100], [7; 100]);
        assert_eq!(bytes[100..], [0; 200]);
        assert_eq!((stats.missing_bytes(), stats.errored_bytes()), (200, 0));
        assert_eq!(reader.read_at(1600, &mut bytes).expect("end"), 0);
    }

    #[test]
    fn a_longer_source_keeps_its_real_length() {
        let stats = ReadSubstitutions::default();
        let reader = TolerantReader::with_stats(vec![0_u8; 4096], 100, &stats).expect("size");
        assert_eq!((reader.len(), reader.missing_tail()), (4096, 0));
    }

    /// A source that fails each read that starts inside `bad`.
    struct BadSectors {
        data: Vec<u8>,
        bad: core::ops::Range<u64>,
        kind: ErrorKind,
    }

    impl ReadAt for BadSectors {
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
            if self.bad.contains(&offset) {
                return Err(self.kind.into());
            }
            // Never read into the bad range in one go, like a real device.
            let wanted = match self.bad.start.checked_sub(offset) {
                Some(good) => clamp(buffer.len(), good),
                None => buffer.len(),
            };
            self.data.read_at(offset, &mut buffer[..wanted])
        }

        fn size(&self) -> io::Result<u64> {
            self.data.size()
        }
    }

    #[test]
    fn read_errors_are_absorbed_one_sector_at_a_time() {
        let data: Vec<u8> = (0..=250).cycle().take(4096).collect();
        let source = BadSectors {
            data: data.clone(),
            bad: 1024..2048,
            kind: ErrorKind::Other,
        };
        let stats = ReadSubstitutions::default();
        let reader = TolerantReader::with_stats(source, 0, &stats).expect("size");
        let mut expected = data;
        expected[1024..2048].fill(0);
        assert_eq!(read_all(&reader), expected);
        assert_eq!((stats.errored_bytes(), stats.read_errors()), (1024, 2));
        assert!(stats.any());

        // Reading the bad range again does not double-count the bytes, but
        // does count the errors — one bad sector hit twice is one bad
        // sector that failed twice.
        reader.read_exact_at(1024, &mut [0; 1024]).expect("read");
        assert_eq!((stats.errored_bytes(), stats.read_errors()), (1024, 4));
    }

    #[test]
    fn an_error_that_is_not_of_the_medium_goes_to_the_caller() {
        for kind in [ErrorKind::Interrupted, ErrorKind::OutOfMemory] {
            let source = BadSectors {
                data: vec![7; 100],
                bad: 0..100,
                kind,
            };
            let stats = ReadSubstitutions::default();
            let reader = TolerantReader::with_stats(source, 0, &stats).expect("size");
            let error = reader.read_at(0, &mut [0; 8]).expect_err("no bytes");
            assert_eq!(io_error_kind(&error), kind);
            assert!(!stats.any());
        }
    }

    #[test]
    fn an_absent_head_is_counted_apart_from_bad_sectors_and_short_dumps() {
        // 60 bytes of medium that begin 40 bytes into a 100-byte volume.
        let medium: Vec<u8> = (0..60).collect();
        let gapped = || crate::LeadingGapReader::new(medium.clone(), 40).expect("size");
        for is_known in [true, false] {
            let stats = ReadSubstitutions::default();
            let reader = TolerantReader::with_stats(gapped(), 100, &stats).expect("size");
            // Only with `std` the error of the gapped reader tells the same.
            let reader = if is_known || cfg!(not(feature = "std")) {
                reader.with_absent_head(40)
            } else {
                reader
            };
            // The second time counts the same bytes.
            for _ in 0..2 {
                let bytes = read_all(&reader);
                assert_eq!(bytes[..40], [0; 40]);
                assert_eq!(bytes[40..], medium);
            }
            assert_eq!(stats.absent_bytes(), 40);
            assert_eq!((stats.missing_bytes(), stats.errored_bytes()), (0, 0));
            assert_eq!(stats.read_errors(), 0);
        }
    }

    #[test]
    fn ranges_coalesce_overlaps_and_neighbours() {
        let mut ranges = Ranges::default();
        for (start, end, expected) in [
            (30, 40, &[(30, 40)][..]),
            (10, 20, &[(10, 20), (30, 40)]),
            (50, 50, &[(10, 20), (30, 40)]),
            (12, 15, &[(10, 20), (30, 40)]),
            (20, 30, &[(10, 40)]),
            (5, 15, &[(5, 40)]),
            (60, 70, &[(5, 40), (60, 70)]),
            (80, 90, &[(5, 40), (60, 70), (80, 90)]),
            (35, 82, &[(5, 90)]),
            (0, 100, &[(0, 100)]),
        ] {
            ranges.add(start, end).expect("memory");
            assert_eq!(ranges.0, expected);
        }
        assert_eq!(ranges.total(), 100);
    }
}
