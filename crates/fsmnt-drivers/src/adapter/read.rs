//! Reads through a parser stream or a raw source.

#[cfg(any(feature = "btrfs", feature = "qnx6"))]
use alloc::vec::Vec;

#[cfg(any(feature = "exfat", feature = "ext", feature = "fat", feature = "ntfs"))]
use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};

/// Reads at `offset` until `buffer` is full or the source ends.
#[cfg(any(feature = "exfat", feature = "ext", feature = "fat", feature = "ntfs"))]
pub(crate) fn read_full_at(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    buffer: &mut [u8],
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read_at(offset + filled as u64, &mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if fsmnt_parser_core::io_error_kind(&error) == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Read `length` bytes at `offset` of a raw source, or as many as the source
/// still holds. A short result is normal on a truncated image.
#[cfg(any(feature = "exfat", feature = "ext", feature = "fat", feature = "ntfs"))]
pub(crate) fn read_available(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    length: usize,
) -> fsmnt_vfs::FsResult<alloc::vec::Vec<u8>> {
    let mut buffer = fsmnt_parser_core::memory::try_zeroed(length)?;
    let filled = read_full_at(source, offset, &mut buffer)?;
    buffer.truncate(filled);
    Ok(buffer)
}

/// The longest target of a symbolic link. Linux permits 4,095 bytes.
#[cfg(any(feature = "btrfs", feature = "qnx6"))]
const MAX_LINK_TARGET: usize = 64 * 1024;

/// Read the target of a symbolic link that is stored like the content of a file.
#[cfg(any(feature = "btrfs", feature = "qnx6"))]
pub(crate) fn read_link_target<E: super::FormatError>(
    path: &str,
    is_link: bool,
    size: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, E>,
) -> fsmnt_vfs::FsResult<Vec<u8>> {
    use fsmnt_vfs::FsError;

    if !is_link {
        return Err(FsError::with_path(FsError::InvalidPath, path));
    }
    let size = usize::try_from(size)
        .ok()
        .filter(|size| *size <= MAX_LINK_TARGET)
        .ok_or_else(|| FsError::damaged("the target of a symbolic link is too long"))?;
    let mut target = Vec::new();
    fsmnt_parser_core::io::read_growing(
        &mut target,
        size,
        || FsError::OutOfMemory,
        |offset, buffer| read(offset, buffer).map_err(|error| error.at(path)),
    )?;
    Ok(target)
}
