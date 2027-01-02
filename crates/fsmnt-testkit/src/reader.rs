//! Counting and corrupting readers.

use std::sync::atomic::{AtomicU64, Ordering};

/// Cumulative operations performed through a [`CountingReader`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoStats {
    read_calls: u64,
    bytes_read: u64,
    seek_calls: u64,
}

impl IoStats {
    /// Number of calls made to the underlying reader.
    #[must_use]
    pub const fn read_calls(self) -> u64 {
        self.read_calls
    }

    /// Total bytes returned by successful reads.
    #[must_use]
    pub const fn bytes_read(self) -> u64 {
        self.bytes_read
    }

    /// Number of calls made to the underlying seek implementation.
    #[must_use]
    pub const fn seek_calls(self) -> u64 {
        self.seek_calls
    }
}

/// Reader wrapper that records I/O operations and transferred bytes.
///
/// Parser tests and benchmarks use this to make changes in device traffic
/// deterministic even when wall-clock timing is noisy.
pub struct CountingReader<R> {
    inner: R,
    /// Requests of several threads count too.
    read_calls: AtomicU64,
    bytes_read: AtomicU64,
    seek_calls: AtomicU64,
}

impl<R> std::fmt::Debug for CountingReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CountingReader")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl<R> CountingReader<R> {
    /// Wrap `inner` with zeroed operation counters.
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            read_calls: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            seek_calls: AtomicU64::new(0),
        }
    }

    /// Current cumulative operation counts.
    #[must_use]
    pub fn stats(&self) -> IoStats {
        IoStats {
            read_calls: self.read_calls.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            seek_calls: self.seek_calls.load(Ordering::Relaxed),
        }
    }

    /// Reset every operation count to zero.
    pub fn reset_stats(&self) {
        for count in [&self.read_calls, &self.bytes_read, &self.seek_calls] {
            count.store(0, Ordering::Relaxed);
        }
    }

    fn count_read(
        &self,
        result: fsmnt_parser_core::io::Result<usize>,
    ) -> fsmnt_parser_core::io::Result<usize> {
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        let read = result?;
        self.bytes_read.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }

    /// Borrow the wrapped reader.
    #[must_use]
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Mutably borrow the wrapped reader.
    pub const fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Consume the wrapper and return the underlying reader.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R> fsmnt_parser_core::io::Read for CountingReader<R>
where
    R: fsmnt_parser_core::io::Read,
{
    fn read(&mut self, buffer: &mut [u8]) -> fsmnt_parser_core::io::Result<usize> {
        let result = self.inner.read(buffer);
        self.count_read(result)
    }
}

impl<R: fsmnt_parser_core::io::ReadAt> fsmnt_parser_core::io::ReadAt for CountingReader<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> fsmnt_parser_core::io::Result<usize> {
        self.count_read(self.inner.read_at(offset, buffer))
    }

    fn size(&self) -> fsmnt_parser_core::io::Result<u64> {
        self.inner.size()
    }
}

impl<R> fsmnt_parser_core::io::Seek for CountingReader<R>
where
    R: fsmnt_parser_core::io::Seek,
{
    fn seek(
        &mut self,
        position: fsmnt_parser_core::io::SeekFrom,
    ) -> fsmnt_parser_core::io::Result<u64> {
        self.seek_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.seek(position)
    }
}

/// Reader wrapper that mutates each successful read before returning it.
///
/// The callback receives the physical stream offset and only the initialized
/// portion of the caller's buffer. Integration tests can use this to inject
/// repeatable corruption without creating modified fixture files.
pub struct MutatingReader<R, F> {
    inner: R,
    position: u64,
    mutator: F,
}

impl<R, F> std::fmt::Debug for MutatingReader<R, F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MutatingReader")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl<R, F> MutatingReader<R, F> {
    /// Wrap `inner` with a callback applied to every non-empty read.
    pub const fn new(inner: R, mutator: F) -> Self {
        Self {
            inner,
            position: 0,
            mutator,
        }
    }

    /// Current byte position tracked across reads and seeks.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Consume the wrapper and return the underlying reader.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R, F> fsmnt_parser_core::io::Read for MutatingReader<R, F>
where
    R: fsmnt_parser_core::io::Read,
    F: FnMut(u64, &mut [u8]),
{
    fn read(&mut self, buffer: &mut [u8]) -> fsmnt_parser_core::io::Result<usize> {
        let start = self.position;
        let read = self.inner.read(buffer)?;
        let initialized = buffer
            .get_mut(..read)
            .ok_or(fsmnt_parser_core::io::ErrorKind::InvalidData)?;
        (self.mutator)(start, initialized);
        let read_u64 =
            u64::try_from(read).map_err(|_| fsmnt_parser_core::io::ErrorKind::InvalidData)?;
        self.position = self
            .position
            .checked_add(read_u64)
            .ok_or(fsmnt_parser_core::io::ErrorKind::InvalidData)?;
        Ok(read)
    }
}

impl<R, F> fsmnt_parser_core::io::Seek for MutatingReader<R, F>
where
    R: fsmnt_parser_core::io::Seek,
{
    fn seek(
        &mut self,
        position: fsmnt_parser_core::io::SeekFrom,
    ) -> fsmnt_parser_core::io::Result<u64> {
        let position = self.inner.seek(position)?;
        self.position = position;
        Ok(position)
    }
}
