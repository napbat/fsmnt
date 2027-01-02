use crate::error::{ErrorKind, ParserError};
use crate::io::{self, Read, Seek, SeekFrom};

/// Unified reader trait for filesystem value readers.
///
/// The reader `R` is bound at the trait level for composable bounds:
/// `where V: FsReadSeek<R>`.
pub trait FsReadSeek<R: Read + Seek> {
    /// The error type returned by read/seek operations.
    type Error: ParserError;

    /// Reads bytes from this value into `buf`, using `r` as the
    /// device reader.
    ///
    /// # Errors
    ///
    /// Returns an implementation-defined error when data cannot be read.
    fn read(&mut self, r: &mut R, buf: &mut [u8]) -> Result<usize, Self::Error>;

    /// Seeks to `pos` within this value's stream, using `r` as the
    /// device reader.
    ///
    /// # Errors
    ///
    /// Returns an implementation-defined error when the target is invalid.
    fn seek(&mut self, r: &mut R, pos: SeekFrom) -> Result<u64, Self::Error>;

    /// Logical position within this value reader's stream.
    /// This is NOT the underlying device stream position.
    fn stream_position(&self) -> u64;

    /// Total length of the data in bytes.
    fn len(&self) -> u64;

    /// Returns `true` if the data is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads exactly `buf.len()` bytes, returning `UnexpectedEof`
    /// on short read.
    ///
    /// # Errors
    ///
    /// Returns the first read error, including `UnexpectedEof` on a short read.
    fn read_exact(&mut self, r: &mut R, mut buf: &mut [u8]) -> Result<(), Self::Error> {
        while !buf.is_empty() {
            match self.read(r, buf) {
                Ok(0) => {
                    return Err(io::Error::from(ErrorKind::UnexpectedEof).into());
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) => {
                    if e.io_kind() == Some(ErrorKind::Interrupted) {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

/// Resolves `pos` for a stream that is at `position` and holds `len` bytes.
///
/// The target can be past the end of the stream. Returns `None` if it is
/// before the start or does not fit in `u64`.
#[must_use]
pub fn seek_target(pos: SeekFrom, position: u64, len: u64) -> Option<u64> {
    match pos {
        SeekFrom::Start(offset) => Some(offset),
        SeekFrom::End(offset) => len.checked_add_signed(offset),
        SeekFrom::Current(offset) => position.checked_add_signed(offset),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::test_support::{SliceReader, TestError};
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn read_exact_success() {
        let mut reader = SliceReader {
            data: b"hello",
            pos: 0,
        };
        let mut dummy = crate::io::Cursor::new(vec![]);
        let mut buf = [0u8; 5];
        reader.read_exact(&mut dummy, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn read_exact_eof_returns_error() {
        let mut reader = SliceReader {
            data: b"hi",
            pos: 0,
        };
        let mut dummy = crate::io::Cursor::new(vec![]);
        let mut buf = [0u8; 10];
        let err = reader.read_exact(&mut dummy, &mut buf).unwrap_err();
        assert_eq!(err.io_kind(), Some(ErrorKind::UnexpectedEof));
    }

    /// Reader that returns `Interrupted` on the first call, then
    /// succeeds on subsequent calls.
    struct InterruptOnceReader {
        inner: SliceReader,
        interrupted: bool,
    }

    impl<R: Read + Seek> FsReadSeek<R> for InterruptOnceReader {
        type Error = TestError;

        fn read(&mut self, r: &mut R, buf: &mut [u8]) -> Result<usize, TestError> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(ErrorKind::Interrupted).into());
            }
            self.inner.read(r, buf)
        }

        fn seek(&mut self, r: &mut R, pos: SeekFrom) -> Result<u64, TestError> {
            self.inner.seek(r, pos)
        }

        fn stream_position(&self) -> u64 {
            FsReadSeek::<R>::stream_position(&self.inner)
        }

        fn len(&self) -> u64 {
            FsReadSeek::<R>::len(&self.inner)
        }
    }

    #[test]
    fn read_exact_retries_on_interrupted() {
        let mut reader = InterruptOnceReader {
            inner: SliceReader {
                data: b"hello",
                pos: 0,
            },
            interrupted: false,
        };
        let mut dummy = crate::io::Cursor::new(vec![]);
        let mut buf = [0u8; 5];
        reader.read_exact(&mut dummy, &mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[test]
    fn is_empty() {
        let reader = SliceReader { data: b"", pos: 0 };
        assert!(FsReadSeek::<crate::io::Cursor<Vec<u8>>>::is_empty(&reader));

        let reader2 = SliceReader { data: b"x", pos: 0 };
        assert!(!FsReadSeek::<crate::io::Cursor<Vec<u8>>>::is_empty(
            &reader2
        ));
    }
}
