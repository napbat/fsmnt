//! Little-endian fields at a byte offset.
//!
//! These functions are for a caller that already checked the range. Each one
//! panics if the field does not fit in the slice.

/// Reads a little-endian `u16` at `offset`.
///
/// # Panics
///
/// Panics if the field extends past the end of `bytes`.
#[inline]
#[must_use]
pub fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(read_array(bytes, offset))
}

/// Reads a little-endian `u32` at `offset`.
///
/// # Panics
///
/// Panics if the field extends past the end of `bytes`.
#[inline]
#[must_use]
pub fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(read_array(bytes, offset))
}

/// Reads a little-endian `u64` at `offset`.
///
/// # Panics
///
/// Panics if the field extends past the end of `bytes`.
#[inline]
#[must_use]
pub fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(read_array(bytes, offset))
}

#[inline]
fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    *bytes[offset..]
        .first_chunk()
        .expect("the caller checked the range of the field")
}
