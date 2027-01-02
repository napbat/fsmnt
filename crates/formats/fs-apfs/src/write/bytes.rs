//! Numbers in the structures of the volume.

use crate::checksum::{MAX_CKSUM_SIZE, fletcher64};
use crate::error::{ApfsError, Result};

const fn short() -> ApfsError {
    ApfsError::Malformed {
        structure: "record",
        reason: "it is shorter than its structure",
    }
}

pub(super) fn array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let rest = bytes.get(offset..).ok_or_else(short)?;
    rest.first_chunk().copied().ok_or_else(short)
}

pub(super) fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    array(bytes, offset).map(u16::from_le_bytes)
}

pub(super) fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    array(bytes, offset).map(u32::from_le_bytes)
}

pub(super) fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    array(bytes, offset).map(u64::from_le_bytes)
}

/// Stores a number, such as `7_u32.to_le_bytes()`. The caller made `bytes` large enough.
pub(super) fn put<const N: usize>(bytes: &mut [u8], offset: usize, value: [u8; N]) {
    bytes[offset..offset + N].copy_from_slice(&value);
}

/// Fills the header of an object, apart from its checksum.
pub(super) fn put_header(block: &mut [u8], oid: u64, xid: u64, kind: u32, subtype: u32) {
    put(block, 8, oid.to_le_bytes());
    put(block, 16, xid.to_le_bytes());
    put(block, 24, kind.to_le_bytes());
    put(block, 28, subtype.to_le_bytes());
}

/// Stores the checksum of an object, which comes last.
pub(super) fn seal(block: &mut [u8]) {
    let sum = fletcher64(&block[MAX_CKSUM_SIZE..]);
    put(block, 0, sum.to_le_bytes());
}
