//! Reads through a parser stream or a raw source.

use std::io::{self, Read, Seek, SeekFrom};

use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_vfs::{FsError, FsResult};

/// Largest single allocation `read_up_to` makes before it has seen data:
/// files past this size are read in growing steps instead of one buffer.
///
/// The declared length comes from on-disk metadata, and on damaged media a
/// corrupt inode can claim petabytes; allocating that up front aborts the
/// whole process (an allocation failure is not a catchable panic), taking
/// the mounted volume with it. Growing the buffer as bytes actually arrive
/// bounds the damage to "this read fails".
const READ_CHUNK_LIMIT: usize = 64 * 1024 * 1024;

/// Read at most `length` bytes through a parser-specific read operation.
///
/// Parser file handles all expose the same incremental-read shape but use
/// different error types and require different volume-reader arguments. The
/// adapter supplies those details in `read`; this helper owns the common
/// allocation, the running offset that `read` receives, EOF handling, and
/// truncation.
///
/// The buffer is sized to `length` for ordinary files and grown in
/// [`READ_CHUNK_LIMIT`] steps for anything larger, so a metadata field that
/// lies about a file's size cannot exhaust memory before a single byte has
/// been read; a read that ends early simply yields the bytes that were
/// there.
pub(crate) fn read_up_to(
    length: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> FsResult<usize>,
) -> FsResult<Vec<u8>> {
    let size = usize::try_from(length)
        .map_err(|_| FsError::Filesystem("file too large to read in one call".to_string()))?;
    let mut buffer = vec![0_u8; size.min(READ_CHUNK_LIMIT)];
    let mut total = 0;

    while total < size {
        if total == buffer.len() {
            // Grow only once the bytes read so far have filled what we have.
            let grown = buffer.len().saturating_add(READ_CHUNK_LIMIT).min(size);
            buffer
                .try_reserve_exact(grown - buffer.len())
                .map_err(|_| {
                    FsError::Filesystem(format!(
                        "cannot allocate {grown} bytes to read a file that claims {length} bytes"
                    ))
                })?;
            buffer.resize(grown, 0);
        }
        let offset = u64::try_from(total).expect("a slice length fits u64");
        let bytes_read = read(offset, &mut buffer[total..])?;
        if bytes_read == 0 {
            break;
        }
        if bytes_read > buffer.len() - total {
            return Err(FsError::Filesystem(
                "filesystem parser returned an invalid read length".to_string(),
            ));
        }
        total += bytes_read;
    }

    buffer.truncate(total);
    Ok(buffer)
}

/// Read a whole parser stream from its start.
pub(crate) fn read_all_through<R: Read + Seek, S: FsReadSeek<R>>(
    stream: &mut S,
    reader: &mut R,
    map_error: impl Fn(S::Error) -> FsError,
) -> FsResult<Vec<u8>> {
    stream
        .seek(reader, SeekFrom::Start(0))
        .map_err(&map_error)?;
    read_up_to(stream.len(), |_, buffer| {
        stream.read(reader, buffer).map_err(&map_error)
    })
}

/// Read `buffer.len()` bytes at `offset` from a positioned parser stream:
/// seek, then read until the buffer is full or the stream ends.
///
/// This is what every adapter's `TargetFilesystem::read_at` should be built
/// on. The trait's default `read_at` calls `read` — the *whole file* — for
/// every chunk the mount backend asks for, which makes copying a large file
/// quadratic in I/O and allocates the entire file per chunk; the parsers
/// all offer a seekable stream, so a positioned read is the honest
/// primitive. Returns 0 at or past the end of the stream, like the trait
/// requires.
pub(crate) fn read_at_through<R: Read + Seek, S: FsReadSeek<R>>(
    stream: &mut S,
    reader: &mut R,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize, S::Error> {
    if buffer.is_empty() || offset >= stream.len() {
        return Ok(0);
    }
    stream.seek(reader, SeekFrom::Start(offset))?;
    let mut total = 0;
    while total < buffer.len() {
        let read = stream.read(reader, &mut buffer[total..])?;
        if read == 0 {
            break;
        }
        total += read;
    }
    Ok(total)
}

/// Read `length` bytes at `offset` of a raw source, or as many as the source
/// still holds. A short result is normal on a truncated image.
pub(crate) fn read_available(
    reader: &mut (impl Read + Seek + ?Sized),
    offset: u64,
    length: usize,
) -> io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0_u8; length];
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// The longest target of a symbolic link. Linux permits 4,095 bytes.
const MAX_LINK_TARGET: u64 = 64 * 1024;

/// Read the target of a symbolic link that is stored like the content of a file.
pub(crate) fn read_link_target(
    path: &str,
    is_link: bool,
    size: u64,
    read: impl FnMut(u64, &mut [u8]) -> FsResult<usize>,
) -> FsResult<Vec<u8>> {
    if !is_link {
        return Err(FsError::InvalidPath(path.to_string()));
    }
    if size > MAX_LINK_TARGET {
        return Err(FsError::Filesystem(format!(
            "the symbolic link {path} states a target of {size} bytes"
        )));
    }
    read_up_to(size, read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_up_to_combines_short_parser_reads() {
        let source = b"abcdef";
        let data = read_up_to(6, |offset, buffer| {
            let offset = usize::try_from(offset).expect("offset fits usize");
            let count = buffer.len().min(2);
            buffer[..count].copy_from_slice(&source[offset..offset + count]);
            Ok(count)
        })
        .expect("read succeeds");

        assert_eq!(data, source);
    }

    #[test]
    fn read_up_to_truncates_at_early_eof() {
        let mut first = true;
        let data = read_up_to(8, |_, buffer| {
            if !first {
                return Ok(0);
            }
            first = false;
            buffer[..3].copy_from_slice(b"abc");
            Ok(3)
        })
        .expect("short file remains readable");

        assert_eq!(data, b"abc");
    }

    #[test]
    fn read_up_to_does_not_preallocate_an_absurd_declared_length() {
        // A corrupt inode claiming petabytes used to abort the process on
        // allocation. The buffer must grow with the data instead, so a
        // parser that stops early leaves a small, correct result.
        let mut calls = 0;
        let data = read_up_to(u64::MAX / 4, |_, buffer| {
            calls += 1;
            if calls > 1 {
                return Ok(0);
            }
            let count = buffer.len().min(5);
            buffer[..count].copy_from_slice(b"hello");
            Ok(count)
        })
        .expect("a lying length must not be fatal");
        assert_eq!(data, b"hello");
    }

    #[test]
    fn read_up_to_grows_past_the_first_chunk_when_data_keeps_coming() {
        // Total > READ_CHUNK_LIMIT, delivered in pieces: every byte arrives.
        let total = READ_CHUNK_LIMIT + 3;
        let mut sent = 0;
        let data = read_up_to(total as u64, |_, buffer| {
            let remaining = total - sent;
            let count = buffer.len().min(remaining).min(1 << 20);
            buffer[..count].fill(0xAB);
            sent += count;
            Ok(count)
        })
        .expect("large read");
        assert_eq!(data.len(), total);
        assert!(data.iter().all(|&b| b == 0xAB));
    }
}
