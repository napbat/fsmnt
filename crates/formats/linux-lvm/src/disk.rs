//! Reads ranges of a member.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::{LvmError, Result};
use crate::io::{Read, Seek, SeekFrom};

/// A reader with the length and the sector size of the member.
pub(crate) struct Disk<'a, R> {
    pub(crate) reader: &'a mut R,
    pub(crate) length: u64,
    pub(crate) sector_size: u64,
}

impl<R: Read + Seek> Disk<'_, R> {
    /// Reads `length` bytes at `offset`. It asks the reader only for full sectors,
    /// because a raw device can refuse other ranges.
    ///
    /// The caller bounds `length`.
    pub(crate) fn read(&mut self, offset: u64, length: usize) -> Result<Vec<u8>> {
        let end = u64::try_from(length)
            .ok()
            .and_then(|length| offset.checked_add(length))
            .filter(|&end| end <= self.length)
            .ok_or(LvmError::OutOfBounds { offset })?;
        let start = offset - offset % self.sector_size;
        let aligned_end = end
            .checked_next_multiple_of(self.sector_size)
            .map_or(self.length, |end| end.min(self.length));
        let out_of_bounds = |_| LvmError::OutOfBounds { offset };
        let size = usize::try_from(aligned_end - start).map_err(out_of_bounds)?;
        let before = usize::try_from(offset - start).map_err(out_of_bounds)?;
        let mut bytes = vec![0; size];
        self.reader.seek(SeekFrom::Start(start))?;
        self.reader.read_exact(&mut bytes)?;
        bytes.truncate(before + length);
        bytes.drain(..before);
        Ok(bytes)
    }
}
