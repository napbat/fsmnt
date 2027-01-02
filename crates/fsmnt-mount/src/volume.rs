//! What both backends do with the filesystem of a volume.

use std::fmt::Display;
use std::io;
use std::ops::Deref;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use fsmnt_vfs::{
    FsError, FsErrorKind, FsResult, MountConfig, OpenedFile, TargetFilesystem, WritableFilesystem,
};
use tracing::warn;

/// A filesystem transferred more bytes than the request has.
#[derive(Debug, thiserror::Error)]
#[error("the filesystem reported {count} bytes for a request of {limit}")]
struct CountError {
    count: usize,
    limit: usize,
}

/// The filesystem of a volume, for many requests at the same time.
///
/// A backend takes this lock first and its own locks after it. It holds its own
/// locks only for a moment, and never while the filesystem works.
pub(crate) enum SharedFilesystem {
    /// Nothing changes, so no lock is necessary.
    ReadOnly(Box<dyn TargetFilesystem>),
    /// Reads share the lock. A change has it alone.
    Writable(RwLock<Box<dyn TargetFilesystem>>),
}

/// The filesystem during one request that changes nothing.
pub(crate) enum Reading<'a> {
    Free(&'a (dyn TargetFilesystem + 'static)),
    Shared(RwLockReadGuard<'a, Box<dyn TargetFilesystem>>),
}

/// The filesystem during one change.
pub(crate) type Changing<'a> = RwLockWriteGuard<'a, Box<dyn TargetFilesystem>>;

impl SharedFilesystem {
    pub(crate) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        if config.is_writable() {
            Self::Writable(RwLock::new(fs))
        } else {
            Self::ReadOnly(fs)
        }
    }

    pub(crate) fn read(&self) -> Reading<'_> {
        match self {
            Self::ReadOnly(fs) => Reading::Free(&**fs),
            Self::Writable(fs) => Reading::Shared(fs.read().unwrap()),
        }
    }

    /// Waits until no other request uses the filesystem.
    pub(crate) fn change(&self) -> FsResult<Changing<'_>> {
        match self {
            Self::ReadOnly(_) => Err(FsError::Unsupported("change a read-only volume")),
            Self::Writable(fs) => Ok(fs.write().unwrap()),
        }
    }
}

impl Deref for Reading<'_> {
    type Target = dyn TargetFilesystem;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Free(fs) => *fs,
            Self::Shared(fs) => &***fs,
        }
    }
}

/// Returns the size that the volume shows.
pub(crate) fn total_bytes(fs: &dyn TargetFilesystem, config: &MountConfig) -> u64 {
    match config.total_bytes {
        0 => fs.total_size().unwrap_or(0),
        total_bytes => total_bytes,
    }
}

/// Returns the write side. `MountConfig::check_access` ensured that it exists.
pub(crate) fn writer(fs: &mut dyn TargetFilesystem) -> FsResult<&mut dyn WritableFilesystem> {
    fs.writer()
        .ok_or(FsError::Unsupported("change this filesystem"))
}

/// Logs an error that tells about the source: the device fails, a structure is
/// damaged, or a key is missing. Each other error is the normal answer to a
/// program, for example to one that looks for a file.
pub(crate) fn log_failure(operation: &str, target: impl Display, error: &FsError) {
    if matches!(
        error.kind(),
        FsErrorKind::Device | FsErrorKind::Corrupt | FsErrorKind::KeyRequired
    ) {
        warn!(%target, %error, "failed to {operation}");
    }
}

/// Fills `buffer` from `offset`, and returns the number of bytes read.
///
/// The count is short only at the end of the file, because a system can take a
/// short read for the end.
pub(crate) fn read_all(
    offset: u64,
    buffer: &mut [u8],
    mut read: impl FnMut(u64, &mut [u8]) -> FsResult<usize>,
) -> FsResult<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        let rest = &mut buffer[filled..];
        let limit = rest.len();
        let count = checked_count(read(advance(offset, filled)?, rest)?, limit)?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    Ok(filled)
}

/// Writes `data` at `offset`, and returns the number of bytes written.
///
/// The count is short only if an error follows the bytes that it counts.
pub(crate) fn write_all(
    fs: &mut dyn WritableFilesystem,
    file: &OpenedFile,
    offset: u64,
    data: &[u8],
) -> FsResult<usize> {
    let mut written = 0;
    while written < data.len() {
        let rest = &data[written..];
        let result = advance(offset, written)
            .and_then(|offset| fs.write_open_file(file, offset, rest))
            .and_then(|count| checked_count(count, rest.len()))
            .and_then(|count| match count {
                0 => Err(FsError::Io(io::ErrorKind::WriteZero.into())),
                count => Ok(count),
            });
        match result {
            Ok(count) => written += count,
            Err(error) if written == 0 => return Err(error),
            Err(error) => {
                warn!(path = file.path(), offset, written, %error, "a write stopped early");
                break;
            }
        }
    }
    Ok(written)
}

/// Returns the offset after `count` bytes.
pub(crate) fn advance(offset: u64, count: usize) -> FsResult<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| offset.checked_add(count))
        .ok_or(FsError::InvalidArgument)
}

/// Rejects a count that a filesystem cannot have transferred.
fn checked_count(count: usize, limit: usize) -> FsResult<usize> {
    if count <= limit {
        Ok(count)
    } else {
        Err(FsError::format(CountError { count, limit }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_ends_only_at_the_end_of_the_file() {
        let file = [1_u8, 2, 3, 4, 5];
        let mut short = |offset: u64, buffer: &mut [u8]| {
            let start = usize::try_from(offset).expect("offset").min(file.len());
            let count = buffer.len().min(2).min(file.len() - start);
            buffer[..count].copy_from_slice(&file[start..start + count]);
            Ok(count)
        };
        let mut buffer = [0; 8];
        let count = read_all(1, &mut buffer, &mut short).expect("read");
        assert_eq!(buffer[..count], file[1..]);
        assert_eq!(read_all(1, &mut buffer[..3], &mut short).ok(), Some(3));
    }

    #[test]
    fn a_count_over_the_request_is_an_error() {
        let result = read_all(0, &mut [0; 4], |_, _| Ok(5));
        assert!(matches!(result, Err(FsError::Format(_))), "{result:?}");
        let result = read_all(u64::MAX, &mut [0; 4], |_, _| Ok(1));
        assert!(
            matches!(result, Err(FsError::InvalidArgument)),
            "{result:?}"
        );
    }
}
