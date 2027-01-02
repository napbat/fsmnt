//! The checksum of all structures: the CRC-32 of zlib.

/// The length of a checksum field.
const LENGTH: usize = 4;

/// Returns the CRC-32 of `bytes`, with zeros in place of the checksum at `field`.
///
/// The caller makes sure that the field is inside `bytes`.
pub(crate) fn crc32_without(bytes: &[u8], field: usize) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&bytes[..field]);
    hasher.update(&[0; LENGTH]);
    hasher.update(&bytes[field + LENGTH..]);
    hasher.finalize()
}

/// Returns the CRC-32 of `bytes`.
pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}
