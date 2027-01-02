//! Files and devices of the host that many threads use at the same time.
//!
//! A [`HostFile`] reads and writes at a position. On Unix, a
//! [`File`] already does this well. On Windows, the system runs the requests of a
//! normal handle one after the other, so 16 threads read a fast drive no faster
//! than one thread. A [`HostFile`] opens the file for overlapped requests, and the
//! drive gets all of them at once.

use std::fs::{File, OpenOptions};
use std::path::Path;

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};

#[cfg(windows)]
mod windows;

/// An open file or device of the host, for many threads at the same time.
#[derive(Debug)]
pub struct HostFile {
    file: File,
    /// The length of a device. A regular file tells its own.
    length: Option<u64>,
}

impl HostFile {
    /// Opens a file read-only.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not open the file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(OpenOptions::new().read(true), path)
    }

    /// Opens a file with the access that `options` states. On Windows, this
    /// replaces the custom flags of `options`.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not open the file.
    pub fn open_with(options: &mut OpenOptions, path: impl AsRef<Path>) -> Result<Self> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;

            options.custom_flags(windows::FILE_FLAG_OVERLAPPED);
        }
        options.open(path).map(Self::from)
    }

    /// States the length of a device, because its metadata does not. Use
    /// [`u64::MAX`] if nobody knows it.
    #[must_use]
    pub fn with_length(mut self, length: u64) -> Self {
        self.length = Some(length);
        self
    }

    /// Returns the file, for its metadata, its locks and its length.
    ///
    /// Do not read or write through it: on Windows, the standard library expects a
    /// handle without `FILE_FLAG_OVERLAPPED`.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.file
    }
}

/// Takes an open file. On Windows, only a handle that somebody opened with
/// `FILE_FLAG_OVERLAPPED` gets its requests at the same time. Another handle also
/// works.
impl From<File> for HostFile {
    fn from(file: File) -> Self {
        Self { file, length: None }
    }
}

impl ReadAt for HostFile {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(&self.file, buffer, offset)
        }
        #[cfg(windows)]
        {
            windows::read_at(&self.file, offset, buffer)
        }
    }

    fn size(&self) -> Result<u64> {
        match self.length {
            Some(length) => Ok(length),
            None => Ok(self.file.metadata()?.len()),
        }
    }
}

impl WriteAt for HostFile {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::write_at(&self.file, data, offset)
        }
        #[cfg(windows)]
        {
            windows::write_at(&self.file, offset, data)
        }
    }

    fn flush(&self) -> Result<()> {
        self.file.sync_data()
    }
}

#[cfg(test)]
mod tests;
