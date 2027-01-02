//! A source that overlays in-memory byte patches on another source.
//!
//! Damaged media often keeps a *copy* of the structure a parser insists on
//! reading from a fixed place: FAT32 and exFAT carry a backup boot region,
//! NTFS mirrors its boot sector at the end of the volume, ext keeps backup
//! superblocks and group-descriptor tables in later block groups. Rather
//! than teaching every parser about every copy, a driver reads the copy,
//! and [`PatchedReader`] presents it at the primary location while every
//! other byte still comes from the source. Nothing is ever written back;
//! the patches live only in this process.

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::{self, ReadAt};
use fsmnt_parser_core::memory::OutOfMemory;

/// One byte range served from memory instead of the underlying source.
struct Patch {
    /// Absolute byte offset the patch starts at.
    offset: u64,
    /// The bytes presented at `offset..offset + bytes.len()`.
    bytes: Vec<u8>,
}

/// A [`ReadAt`] that substitutes in-memory patches for chosen byte ranges of
/// another one.
///
/// Reads never straddle a patch boundary: a read stops where the next patch
/// begins (or where the current one ends), so callers that use
/// [`read_exact_at`](ReadAt::read_exact_at) see one seamless byte stream.
/// Patches must not overlap; the last one added wins if they do, but that is a
/// caller bug rather than a feature.
pub struct PatchedReader<R> {
    inner: R,
    /// Kept sorted by offset.
    patches: Vec<Patch>,
}

impl<R> fmt::Debug for PatchedReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PatchedReader")
            .field("patches", &self.patches.len())
            .finish_non_exhaustive()
    }
}

impl<R> PatchedReader<R> {
    /// Wrap `inner` with no patches yet.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            patches: Vec::new(),
        }
    }

    /// Present `bytes` at `offset` instead of whatever `inner` holds there.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn with_patch(mut self, offset: u64, bytes: Vec<u8>) -> Result<Self, OutOfMemory> {
        self.add_patch(offset, bytes)?;
        Ok(self)
    }

    /// Present `bytes` at `offset` instead of whatever `inner` holds there.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn add_patch(&mut self, offset: u64, bytes: Vec<u8>) -> Result<(), OutOfMemory> {
        if !bytes.is_empty() {
            let at = self.patches.partition_point(|patch| patch.offset < offset);
            self.patches.try_reserve(1)?;
            self.patches.insert(at, Patch { offset, bytes });
        }
        Ok(())
    }

    /// Give back the underlying source; the patches are dropped.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: ReadAt> ReadAt for PatchedReader<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        // The last patch that starts at or before the offset is the only one
        // that can cover it, since patches do not overlap.
        let after = self.patches.partition_point(|patch| patch.offset <= offset);
        if let Some(patch) = after.checked_sub(1).map(|index| &self.patches[index])
            && let Ok(within) = usize::try_from(offset - patch.offset)
            && let Some(rest) = patch.bytes.get(within..).filter(|rest| !rest.is_empty())
        {
            let count = rest.len().min(buffer.len());
            buffer[..count].copy_from_slice(&rest[..count]);
            return Ok(count);
        }
        // The bytes of the next patch must not come from the source.
        let limit = self.patches.get(after).map_or(buffer.len(), |next| {
            usize::try_from(next.offset - offset).map_or(buffer.len(), |gap| gap.min(buffer.len()))
        });
        self.inner.read_at(offset, &mut buffer[..limit])
    }

    /// Patches only replace bytes that exist, so the end is the one of the
    /// source.
    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patched(patches: &[(u64, &[u8])]) -> PatchedReader<Vec<u8>> {
        let mut reader = PatchedReader::new((0..64).collect());
        for &(offset, bytes) in patches {
            reader.add_patch(offset, bytes.to_vec()).expect("memory");
        }
        reader
    }

    fn read<const LENGTH: usize>(reader: &PatchedReader<Vec<u8>>, offset: u64) -> [u8; LENGTH] {
        let mut bytes = [0; LENGTH];
        reader.read_exact_at(offset, &mut bytes).expect("read");
        bytes
    }

    #[test]
    fn patches_replace_their_ranges_and_nothing_else() {
        // The order of the patches does not matter.
        let reader = patched(&[(40, &[2; 2]), (4, &[1; 4]), (60, &[])]);
        assert_eq!(read(&reader, 0), [0, 1, 2, 3, 1, 1, 1, 1, 8, 9, 10, 11]);
        assert_eq!(read(&reader, 6), [1, 1, 8]);
        assert_eq!(read(&reader, 39), [39, 2, 2, 42]);
        assert_eq!(read(&reader, 60), [60, 61, 62, 63]);
        assert_eq!(reader.size().expect("size"), 64);
        assert_eq!(reader.read_at(64, &mut [0; 4]).expect("the end"), 0);
        assert_eq!(reader.into_inner().len(), 64);
    }
}
