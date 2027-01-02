//! A source of the host that has one position.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use fsmnt_parser_core::io::{self, Read, ReadAt, Seek, SeekFrom};

use super::clamp;

/// Makes a [`ReadAt`] from a [`Read`] and [`Seek`] of a library that has nothing
/// better, such as the decoder of an EWF image.
///
/// The inner reader has one position, so each request waits until the one before
/// it is complete. Use this only if the source cannot read at a position.
pub struct SeekSource<R> {
    inner: Mutex<R>,
    length: u64,
}

impl<R> fmt::Debug for SeekSource<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeekSource")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl<R: Read + Seek> SeekSource<R> {
    /// Takes the reader, and asks it for its length. The length must not change
    /// later.
    ///
    /// # Errors
    ///
    /// Returns an error if the reader cannot tell its length.
    pub fn new(mut inner: R) -> io::Result<Self> {
        let length = inner.seek(SeekFrom::End(0))?;
        Ok(Self {
            inner: Mutex::new(inner),
            length,
        })
    }

    /// Returns the inner reader, at an unknown position.
    pub fn into_inner(self) -> R {
        self.inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<R: Read + Seek + Send> ReadAt for SeekSource<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let wanted = clamp(buffer.len(), self.length.saturating_sub(offset));
        if wanted == 0 {
            return Ok(0);
        }
        // Each request seeks first, so a panic in another one leaves no state.
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.seek(SeekFrom::Start(offset))?;
        inner.read(&mut buffer[..wanted])
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.length)
    }
}

#[cfg(test)]
mod tests {
    use fsmnt_parser_core::io::Cursor;

    use super::*;

    #[test]
    fn reads_do_not_depend_on_the_position() {
        let source = SeekSource::new(Cursor::new(vec![1_u8, 2, 3, 4])).expect("length");
        assert_eq!(source.size().expect("size"), 4);
        let mut bytes = [0; 2];
        for (offset, expected) in [(2, [3, 4]), (0, [1, 2])] {
            source.read_exact_at(offset, &mut bytes).expect("read");
            assert_eq!(bytes, expected);
        }
        assert_eq!(source.read_at(3, &mut bytes).expect("read"), 1);
        assert_eq!(source.read_at(4, &mut bytes).expect("read"), 0);
    }
}
