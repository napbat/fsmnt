//! Reads and writes at a position, for many threads at the same time.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::{Cursor, Read, Result, Seek, SeekFrom, Write, seek_target};
use crate::ErrorKind;

/// A source of bytes that many threads can read at the same time.
///
/// A source has no current position, so two reads do not disturb each other. It
/// must not hold a lock while it waits for a device: a driver can call it where
/// other requests of the volume continue.
///
/// A parser needs a [`Read`] and [`Seek`]. Give it a [`ReadCursor`] of its own.
pub trait ReadAt: Send + Sync {
    /// Reads bytes from `offset` into the start of `buffer`, and returns their
    /// number. Zero means the end of the source, or an empty buffer.
    ///
    /// # Errors
    ///
    /// Returns the error of the device.
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize>;

    /// Returns the length of the source in bytes, or `u64::MAX` if nobody knows
    /// it.
    ///
    /// # Errors
    ///
    /// Returns the error of the device.
    fn size(&self) -> Result<u64>;

    /// Fills `buffer` with the bytes from `offset`.
    ///
    /// # Errors
    ///
    /// Returns the error of the device, or [`ErrorKind::UnexpectedEof`] if the
    /// source ends before `buffer` is full.
    fn read_exact_at(&self, mut offset: u64, mut buffer: &mut [u8]) -> Result<()> {
        while !buffer.is_empty() {
            match self.read_at(offset, buffer) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(count) => {
                    buffer = &mut buffer[count..];
                    offset += count as u64;
                }
                Err(error) if crate::io_error_kind(&error) == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// A [`ReadAt`] that can also change its bytes.
///
/// Two writes to the same bytes at the same time give one of the two results, or
/// a mix. The caller orders them.
pub trait WriteAt: ReadAt {
    /// Writes the start of `data` at `offset`, and returns the number of bytes.
    ///
    /// # Errors
    ///
    /// Returns the error of the device.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize>;

    /// Writes all of `data` at `offset`.
    ///
    /// # Errors
    ///
    /// Returns the error of the device, or an error if the device does not take
    /// all bytes. The start of `data` can then be on the device.
    fn write_all_at(&self, mut offset: u64, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            match self.write_at(offset, data) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(count) => {
                    data = &data[count..];
                    offset += count as u64;
                }
                Err(error) if crate::io_error_kind(&error) == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Waits until the device has all bytes that were written before.
    ///
    /// # Errors
    ///
    /// Returns the error of the device.
    fn flush(&self) -> Result<()>;
}

macro_rules! forward {
    ($($pointer:ty),*) => {$(
        impl<S: ReadAt + ?Sized> ReadAt for $pointer {
            fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
                (**self).read_at(offset, buffer)
            }

            fn size(&self) -> Result<u64> {
                (**self).size()
            }

            fn read_exact_at(&self, offset: u64, buffer: &mut [u8]) -> Result<()> {
                (**self).read_exact_at(offset, buffer)
            }
        }

        impl<S: WriteAt + ?Sized> WriteAt for $pointer {
            fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
                (**self).write_at(offset, data)
            }

            fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
                (**self).write_all_at(offset, data)
            }

            fn flush(&self) -> Result<()> {
                (**self).flush()
            }
        }
    )*};
}

forward!(&S, Box<S>, Arc<S>);

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|start| self.get(start..))
            .unwrap_or_default();
        let count = rest.len().min(buffer.len());
        buffer[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        Ok(self.len() as u64)
    }
}

impl ReadAt for Vec<u8> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.as_slice().read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.as_slice().size()
    }
}

/// The position of the cursor has no meaning here.
impl<T: AsRef<[u8]> + Send + Sync> ReadAt for Cursor<T> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.get_ref().as_ref().read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.get_ref().as_ref().size()
    }
}

/// The system keeps no position for these reads. The length is the one that the
/// metadata tells, so it is zero for a device on most systems.
///
/// Windows runs the requests of one handle one after the other, if the program
/// opened it without `FILE_FLAG_OVERLAPPED`.
#[cfg(feature = "std")]
impl ReadAt for std::fs::File {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(self, buffer, offset)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_read(self, buffer, offset)
        }
    }

    fn size(&self) -> Result<u64> {
        Ok(self.metadata()?.len())
    }
}

#[cfg(feature = "std")]
impl WriteAt for std::fs::File {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::write_at(self, data, offset)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::FileExt::seek_write(self, data, offset)
        }
    }

    fn flush(&self) -> Result<()> {
        self.sync_data()
    }
}

/// The position of one request in a source that other requests share.
///
/// It is cheap: a request makes one and drops it at its end.
///
/// ```
/// use fsmnt_parser_core::io::{Read, ReadCursor, Seek, SeekFrom};
///
/// let source = b"superblock".to_vec();
/// let (mut first, mut second) = (ReadCursor::new(&source), ReadCursor::new(&source));
/// second.seek(SeekFrom::Start(5))?;
/// let mut bytes = [0; 5];
/// first.read_exact(&mut bytes)?;
/// assert_eq!(&bytes, b"super");
/// second.read_exact(&mut bytes)?;
/// assert_eq!(&bytes, b"block");
/// # Ok::<(), fsmnt_parser_core::io::Error>(())
/// ```
pub struct ReadCursor<'s, S: ?Sized> {
    source: &'s S,
    position: u64,
}

impl<'s, S: ?Sized> ReadCursor<'s, S> {
    /// Makes a cursor at the start of `source`.
    #[must_use]
    pub const fn new(source: &'s S) -> Self {
        Self {
            source,
            position: 0,
        }
    }

    /// Returns the source.
    #[must_use]
    pub const fn source(&self) -> &'s S {
        self.source
    }
}

impl<S: ?Sized> Clone for ReadCursor<'_, S> {
    fn clone(&self) -> Self {
        Self {
            source: self.source,
            position: self.position,
        }
    }
}

impl<S: ?Sized> fmt::Debug for ReadCursor<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadCursor")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl<S: ReadAt + ?Sized> Read for ReadCursor<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let count = self.source.read_at(self.position, buffer)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl<S: ReadAt + ?Sized> Seek for ReadCursor<'_, S> {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        let length = match position {
            SeekFrom::End(_) => self.source.size()?,
            SeekFrom::Start(_) | SeekFrom::Current(_) => 0,
        };
        self.position = seek_target(position, self.position, length)
            .ok_or_else(|| super::Error::from(ErrorKind::InvalidInput))?;
        Ok(self.position)
    }
}

impl<S: WriteAt + ?Sized> Write for ReadCursor<'_, S> {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        let count = self.source.write_at(self.position, data)?;
        self.position += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> Result<()> {
        self.source.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_past_the_end_is_empty_and_a_full_read_fails() {
        let source = Vec::from([1_u8, 2, 3]);
        let mut buffer = [0; 2];
        assert_eq!(source.read_at(2, &mut buffer).expect("read"), 1);
        assert_eq!(source.read_at(u64::MAX, &mut buffer).expect("read"), 0);
        let error = source.read_exact_at(2, &mut buffer).expect_err("too short");
        assert_eq!(crate::io_error_kind(&error), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_cursor_counts_from_the_end_of_the_source() {
        let source = Vec::from([1_u8, 2, 3]);
        let mut cursor = ReadCursor::new(&source);
        assert_eq!(cursor.seek(SeekFrom::End(-1)).expect("seek"), 2);
        let mut buffer = [0; 1];
        cursor.read_exact(&mut buffer).expect("read");
        assert_eq!(buffer, [3]);
        assert!(cursor.seek(SeekFrom::Current(-4)).is_err());
    }
}
