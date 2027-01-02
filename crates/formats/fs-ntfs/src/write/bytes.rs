//! Little-endian fields, and conversions between lengths and offsets.

use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, SeekFrom, Write};

/// A length in memory as an offset of the volume.
pub(super) fn wide(length: usize) -> u64 {
    u64::try_from(length).expect("a length in memory fits u64")
}

/// An offset or a length of the volume as a length in memory.
pub(super) fn narrow(length: u64) -> Result<usize> {
    usize::try_from(length).map_err(|_| NtfsError::FileTooLarge)
}

/// A length in a field of 16 bits. The structures have at most 64 KiB, and the
/// callers check their capacity first.
pub(super) fn short(length: usize) -> u16 {
    u16::try_from(length).expect("the structure has a checked capacity")
}

/// A length in a field of 32 bits, with the same rule as [`short`].
pub(super) fn long(length: usize) -> u32 {
    u32::try_from(length).expect("the structure has a checked capacity")
}

pub(super) fn field<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

pub(super) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    field(bytes, at).map(u16::from_le_bytes)
}

pub(super) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    field(bytes, at).map(u32::from_le_bytes)
}

pub(super) fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    field(bytes, at).map(u64::from_le_bytes)
}

/// A field of 16 bits as a position in the same structure.
pub(super) fn offset16(bytes: &[u8], at: usize) -> Option<usize> {
    u16_at(bytes, at).map(usize::from)
}

/// A field of 32 bits as a position in the same structure.
pub(super) fn offset32(bytes: &[u8], at: usize) -> Option<usize> {
    u32_at(bytes, at).and_then(|value| usize::try_from(value).ok())
}

/// Stores `value` at `at`, which must be inside `bytes`.
pub(super) fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

pub(super) fn append(bytes: &mut alloc::vec::Vec<u8>, value: &[u8]) -> Result<()> {
    bytes.try_reserve(value.len())?;
    bytes.extend_from_slice(value);
    Ok(())
}

/// Replaces `range` of `bytes` with `value`.
pub(super) fn splice(
    bytes: &mut alloc::vec::Vec<u8>,
    range: impl core::ops::RangeBounds<usize>,
    value: &[u8],
) -> Result<()> {
    bytes.try_reserve(value.len())?;
    bytes.splice(range, value.iter().copied());
    Ok(())
}

pub(super) fn read_at<T: Read + Seek>(fs: &mut T, offset: u64, data: &mut [u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.read_exact(data)?)
}

pub(super) fn write_at<T: Write + Seek>(fs: &mut T, offset: u64, data: &[u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.write_all(data)?)
}

/// Fills a part of the volume with one byte.
pub(super) fn fill_at<T: Write + Seek>(
    fs: &mut T,
    offset: u64,
    mut length: u64,
    block: &[u8],
) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    while length > 0 {
        let part = usize::try_from(length).map_or(block.len(), |length| length.min(block.len()));
        fs.write_all(&block[..part])?;
        length -= wide(part);
    }
    Ok(())
}
