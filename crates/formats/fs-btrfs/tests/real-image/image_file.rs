//! Sources of the parser: an image file, and one that damages what it reads.

use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use fs_btrfs::io::{ReadAt, Result};

/// Gives a file the I/O trait of the parser, with and without `std`.
pub(crate) struct ImageFile(File);

impl ImageFile {
    pub(crate) fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        File::open(path).map(Self)
    }
}

impl ReadAt for ImageFile {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(&self.0, buffer, offset);
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(&self.0, buffer, offset);
        read.map_err(|_| fs_btrfs::io::ErrorKind::Other.into())
    }

    fn size(&self) -> Result<u64> {
        let metadata = self.0.metadata();
        metadata
            .map(|metadata| metadata.len())
            .map_err(|_| fs_btrfs::io::ErrorKind::Other.into())
    }
}

/// Damages the bytes of a file on their way to the parser.
pub(crate) struct Corrupting<'c, F> {
    file: ImageFile,
    /// Gets the offset and the bytes, and tells whether it changed them.
    damage: F,
    corruptions: &'c AtomicU32,
}

impl<'c, F: Fn(u64, &mut [u8]) -> bool + Send + Sync> Corrupting<'c, F> {
    pub(crate) fn open(path: impl AsRef<Path>, corruptions: &'c AtomicU32, damage: F) -> Self {
        Self {
            file: ImageFile::open(path).expect("fixture member"),
            damage,
            corruptions,
        }
    }
}

impl<F: Fn(u64, &mut [u8]) -> bool + Send + Sync> ReadAt for Corrupting<'_, F> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let count = self.file.read_at(offset, buffer)?;
        if (self.damage)(offset, &mut buffer[..count]) {
            self.corruptions.fetch_add(1, Ordering::Relaxed);
        }
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        self.file.size()
    }
}
