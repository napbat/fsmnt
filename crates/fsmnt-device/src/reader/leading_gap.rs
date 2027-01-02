//! A medium that begins *inside* the volume it belongs to.
//!
//! An acquisition does not always start at byte zero of a filesystem: a
//! slice cut out of an eMMC, a `dd` that began late, a vendor partition
//! imaged out of the middle of an ext4 volume. The bytes in front of such a
//! medium are not zeros and they are not an end of file — they are a range
//! the medium does not carry at all, and a reader that answered them with
//! zeros would invent evidence that was never acquired.
//!
//! [`LeadingGapReader`] presents the whole volume — `gap` absent bytes,
//! then everything the medium holds — so a filesystem opened through a
//! surviving backup superblock can address its structures at the offsets
//! its own geometry names, instead of every offset being wrong by `gap`. A
//! read that touches the absent head fails, carrying an [`AbsentHead`]
//! marker inside the `io::Error`; that marker is how
//! [`TolerantReader`](crate::TolerantReader) tells "never acquired" apart
//! from "the drive failed this sector" and counts the two separately. Without
//! the feature `std`, an `io::Error` carries nothing, so the caller tells the
//! gap with [`TolerantReader::with_absent_head`](crate::TolerantReader::with_absent_head).

use core::fmt;

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};

use super::clamp;

/// Marker payload inside the `io::Error` a [`LeadingGapReader`] fails an
/// absent-head read with.
///
/// `io::ErrorKind` has no variant for "these bytes are not part of this
/// medium", and inventing one is not in this crate's gift, so the fact
/// travels as the error's inner value. With the feature `std`,
/// `AbsentHead::in_error` gets it back with a downcast. Anything that merely
/// propagates the error keeps the marker intact, so an adapter several layers up
/// can still act on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsentHead {
    /// Bytes at the front of the volume the medium does not carry.
    gap: u64,
    /// Volume offset the failed read started at, which lies inside the gap.
    read_offset: u64,
    /// Length of the failed read, so a log says how much was being asked
    /// for and not just where.
    read_length: u64,
}

impl AbsentHead {
    /// Record a read that reached into the first `gap` bytes of a volume.
    #[must_use]
    pub const fn new(gap: u64, read_offset: u64, read_length: u64) -> Self {
        Self {
            gap,
            read_offset,
            read_length,
        }
    }

    /// The marker inside `error`, or `None` when the failure was an
    /// ordinary I/O error rather than an absent head.
    ///
    /// This is the discrimination the whole design exists for: a bad sector
    /// is a defect of the medium, an absent head is a boundary of the
    /// acquisition, and a report that folded them together would say the
    /// evidence was damaged when it was merely incomplete.
    #[cfg(feature = "std")]
    #[must_use]
    pub fn in_error(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref::<Self>()
    }

    /// Bytes at the front of the volume the medium does not carry.
    #[must_use]
    pub const fn gap(&self) -> u64 {
        self.gap
    }

    /// Volume offset the failed read started at.
    #[must_use]
    pub const fn read_offset(&self) -> u64 {
        self.read_offset
    }

    /// Length of the failed read.
    #[must_use]
    pub const fn read_length(&self) -> u64 {
        self.read_length
    }
}

impl fmt::Display for AbsentHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the medium begins {gap} bytes into this volume; bytes 0..{gap} are absent (the \
             {length}-byte read at {offset} lies in them)",
            gap = self.gap,
            length = self.read_length,
            offset = self.read_offset,
        )
    }
}

impl core::error::Error for AbsentHead {}

impl From<AbsentHead> for io::Error {
    fn from(head: AbsentHead) -> Self {
        ErrorKind::Other.with_error(head)
    }
}

/// Presents a volume whose first `gap` bytes the
/// medium never carried.
///
/// The reader is `gap + inner_len` bytes long. Everything from `gap`
/// onwards maps to the inner source at `offset - gap`; everything before
/// it fails with an [`AbsentHead`] error. A read that would straddle the
/// boundary from the absent side fails whole rather than returning the tail
/// it could satisfy: a partial read at an offset the caller did not ask for
/// is harder to reason about than a refusal, and the caller that wants the
/// present bytes can simply read from `gap`.
pub struct LeadingGapReader<R> {
    inner: R,
    /// Bytes at the front of the volume that the medium does not carry.
    gap: u64,
    /// Length of what the medium does carry.
    inner_len: u64,
}

impl<R> fmt::Debug for LeadingGapReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeadingGapReader")
            .field("gap", &self.gap)
            .field("inner_len", &self.inner_len)
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> LeadingGapReader<R> {
    /// Present `inner` as the bytes from `gap` onwards of a longer volume.
    ///
    /// # Errors
    ///
    /// Returns an error if the length of `inner` cannot be determined.
    pub fn new(inner: R, gap: u64) -> io::Result<Self> {
        let inner_len = inner.size()?;
        Ok(Self {
            inner,
            gap,
            inner_len,
        })
    }

    /// Bytes at the front of the volume the medium does not carry.
    #[must_use]
    pub const fn gap(&self) -> u64 {
        self.gap
    }

    /// Length of the whole volume: the absent head plus what the medium
    /// carries.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.gap.saturating_add(self.inner_len)
    }

    /// Whether the volume has no bytes at all, absent or present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes the medium actually carries.
    #[must_use]
    pub const fn carried_len(&self) -> u64 {
        self.inner_len
    }

    /// Consume the adapter and return the medium underneath it.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: ReadAt> ReadAt for LeadingGapReader<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let wanted = clamp(buffer.len(), self.len().saturating_sub(offset));
        if wanted == 0 {
            return Ok(0);
        }
        let Some(inner_offset) = offset.checked_sub(self.gap) else {
            return Err(AbsentHead::new(self.gap, offset, wanted as u64).into());
        };
        self.inner.read_at(inner_offset, &mut buffer[..wanted])
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use fsmnt_parser_core::io_error_kind;

    use super::*;

    /// A 100-byte medium that begins 40 bytes into its volume.
    fn reader() -> LeadingGapReader<Vec<u8>> {
        LeadingGapReader::new((0..100).collect(), 40).expect("a vector knows its length")
    }

    #[test]
    fn bytes_from_the_gap_onwards_are_the_mediums_own() {
        let reader = reader();
        assert_eq!((reader.carried_len(), reader.len()), (100, 140));
        let mut bytes = [0xff; 16];
        assert_eq!(reader.read_at(40, &mut bytes).expect("read"), 16);
        assert_eq!(bytes[..4], [0, 1, 2, 3]);
        assert_eq!(reader.read_at(135, &mut bytes).expect("read"), 5);
        assert_eq!(bytes[..5], [95, 96, 97, 98, 99]);
        assert_eq!(reader.read_at(140, &mut bytes).expect("past the end"), 0);
    }

    #[test]
    fn a_read_that_starts_in_the_absent_head_fails_whole() {
        let mut bytes = [0xff; 8];
        for offset in [0, 36] {
            let error = reader()
                .read_at(offset, &mut bytes)
                .expect_err("the head is absent");
            assert_eq!(bytes, [0xff; 8]);
            #[cfg(feature = "std")]
            {
                let marker = AbsentHead::in_error(&error).expect("the error has the marker");
                assert_eq!(*marker, AbsentHead::new(40, offset, 8));
            }
            assert_ne!(io_error_kind(&error), ErrorKind::UnexpectedEof);
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn an_ordinary_io_error_is_not_mistaken_for_an_absent_head() {
        let error = io::Error::other("medium error");
        assert!(AbsentHead::in_error(&error).is_none());
    }
}
