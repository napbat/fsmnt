//! The value reader that the unit tests of this module share.

use super::{Error, FsReadSeek, Read, Seek, SeekFrom, seek_target};
use crate::error::{ErrorKind, ParserError, io_error_kind};

#[derive(Debug)]
pub(super) struct TestError(Error);

impl From<Error> for TestError {
    fn from(error: Error) -> Self {
        Self(error)
    }
}

impl ParserError for TestError {
    fn io_kind(&self) -> Option<ErrorKind> {
        Some(io_error_kind(&self.0))
    }

    fn byte_offset(&self) -> Option<u64> {
        None
    }
}

/// Minimal value reader: reads from a fixed slice.
pub(super) struct SliceReader {
    pub(super) data: &'static [u8],
    pub(super) pos: u64,
}

impl<R: Read + Seek> FsReadSeek<R> for SliceReader {
    type Error = TestError;

    fn read(&mut self, _r: &mut R, buf: &mut [u8]) -> Result<usize, TestError> {
        let position = usize::try_from(self.pos).expect("test position fits usize");
        let remaining = &self.data[position..];
        let n = buf.len().min(remaining.len());
        buf[..n].copy_from_slice(&remaining[..n]);
        self.pos += u64::try_from(n).expect("read length fits u64");
        Ok(n)
    }

    fn seek(&mut self, _r: &mut R, pos: SeekFrom) -> Result<u64, TestError> {
        let len = u64::try_from(self.data.len()).expect("slice length fits u64");
        self.pos =
            seek_target(pos, self.pos, len).ok_or_else(|| Error::from(ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }

    fn stream_position(&self) -> u64 {
        self.pos
    }

    fn len(&self) -> u64 {
        u64::try_from(self.data.len()).expect("slice length fits u64")
    }
}
