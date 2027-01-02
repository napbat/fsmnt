//! The checksum of LVM: the CRC-32 of zlib, with another start value and without
//! the inversion.

/// The value of the register before the first byte.
const INITIAL: u32 = 0xf597_a6cf;

/// Returns the checksum of the parts, one after the other.
pub(crate) fn checksum(parts: &[&[u8]]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!INITIAL);
    for part in parts {
        hasher.update(part);
    }
    !hasher.finalize()
}
