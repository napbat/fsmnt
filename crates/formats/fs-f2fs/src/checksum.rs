//! The CRC-32 of F2FS, which does not invert the state.

/// The initial state for the superblock, the checkpoint and a cluster.
const MAGIC_SEED: u32 = crate::superblock::F2FS_MAGIC;

/// Adds `bytes` to the raw state `state`, as `crc32_le` of Linux does.
pub(crate) fn update(state: u32, bytes: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!state);
    hasher.update(bytes);
    !hasher.finalize()
}

/// Returns the checksum of a superblock, a checkpoint or a cluster.
pub(crate) fn checksum(bytes: &[u8]) -> u32 {
    update(MAGIC_SEED, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_is_the_one_of_the_standard_checksum() {
        assert_eq!(!update(!0, b"123456789"), 0xCBF4_3926);
        assert_eq!(update(checksum(b"1234"), b"56789"), checksum(b"123456789"));
    }
}
