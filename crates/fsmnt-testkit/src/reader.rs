//! In-memory, counting and corrupting readers.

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
    stats: IoStats,
}

impl<R> std::fmt::Debug for CountingReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CountingReader")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<R> CountingReader<R> {
    /// Wrap `inner` with zeroed operation counters.
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            stats: IoStats {
                read_calls: 0,
                bytes_read: 0,
                seek_calls: 0,
            },
        }
    }

    /// Current cumulative operation counts.
    #[must_use]
    pub const fn stats(&self) -> IoStats {
        self.stats
    }

    /// Reset every operation count to zero.
    pub fn reset_stats(&mut self) {
        self.stats = IoStats::default();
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
        self.stats.read_calls = self.stats.read_calls.saturating_add(1);
        let read = self.inner.read(buffer)?;
        self.stats.bytes_read = self
            .stats
            .bytes_read
            .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        Ok(read)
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
        self.stats.seek_calls = self.stats.seek_calls.saturating_add(1);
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

/// In-memory cursor compatible with both `std::io` and the parsers'
/// no-std I/O traits.
#[derive(Clone, Debug, Default)]
pub struct Cursor<T> {
    inner: std::io::Cursor<T>,
}

impl<T> Cursor<T> {
    /// Creates a cursor over `inner`.
    pub fn new(inner: T) -> Self {
        Self {
            inner: std::io::Cursor::new(inner),
        }
    }

    /// Returns a shared reference to the underlying value.
    pub const fn get_ref(&self) -> &T {
        self.inner.get_ref()
    }

    /// Returns a mutable reference to the underlying value.
    pub const fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }

    /// Consumes the cursor and returns the underlying value.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }

    /// Returns the current byte position.
    pub const fn position(&self) -> u64 {
        self.inner.position()
    }

    /// Sets the current byte position.
    pub const fn set_position(&mut self, position: u64) {
        self.inner.set_position(position);
    }
}

impl<T> std::io::Write for Cursor<T>
where
    std::io::Cursor<T>: std::io::Write,
{
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(&mut self.inner, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.inner)
    }
}

impl<T> fsmnt_parser_core::io::Read for Cursor<T>
where
    T: AsRef<[u8]>,
{
    fn read(&mut self, buf: &mut [u8]) -> fsmnt_parser_core::io::Result<usize> {
        let data = self.inner.get_ref().as_ref();
        let position = usize::try_from(self.inner.position()).unwrap_or(usize::MAX);
        if position >= data.len() {
            return Ok(0);
        }
        let amount = buf.len().min(data.len() - position);
        buf[..amount].copy_from_slice(&data[position..position + amount]);
        let amount_u64 = u64::try_from(amount).expect("read length fits in u64");
        self.inner
            .set_position(self.inner.position().saturating_add(amount_u64));
        Ok(amount)
    }
}

impl<T> fsmnt_parser_core::io::Seek for Cursor<T>
where
    T: AsRef<[u8]>,
{
    fn seek(
        &mut self,
        position: fsmnt_parser_core::io::SeekFrom,
    ) -> fsmnt_parser_core::io::Result<u64> {
        let new_position = match position {
            fsmnt_parser_core::io::SeekFrom::Start(offset) => Some(offset),
            fsmnt_parser_core::io::SeekFrom::End(offset) => {
                let len = u64::try_from(self.inner.get_ref().as_ref().len())
                    .expect("buffer length fits in u64");
                offset_position(len, offset)
            }
            fsmnt_parser_core::io::SeekFrom::Current(offset) => {
                offset_position(self.inner.position(), offset)
            }
        };
        let Some(new_position) = new_position else {
            return Err(fsmnt_parser_core::io::ErrorKind::InvalidInput.into());
        };
        self.inner.set_position(new_position);
        Ok(new_position)
    }
}

fn offset_position(position: u64, offset: i64) -> Option<u64> {
    if offset >= 0 {
        position.checked_add(u64::try_from(offset).ok()?)
    } else {
        position.checked_sub(offset.unsigned_abs())
    }
}
