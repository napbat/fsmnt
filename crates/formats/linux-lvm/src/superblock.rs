//! The superblock that the kernel target `dm-raid` keeps at the start of each
//! `_rmeta_` volume.

use fsmnt_parser_core::bytes;

/// The bytes of the superblock that the crate reads.
pub(crate) const SIZE: usize = 512;

/// The state of the images of a RAID, as one of them knows it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Superblock {
    /// The number of changes. The image with the largest one knows best.
    pub(crate) events: u64,
    /// One bit for each image that failed.
    failed: [u64; 4],
    /// The image itself has all its bytes.
    pub(crate) complete: bool,
    /// The layout changes, or the data does not start at the first byte.
    pub(crate) reshaped: bool,
}

impl Superblock {
    /// Parses a superblock. `None` if there is none.
    pub(crate) fn parse(block: &[u8]) -> Option<Self> {
        if block.len() < SIZE || !block.starts_with(b"DmRd") {
            return None;
        }
        // Version 1.9.0 of the target added the fields after the flags.
        let extended = bytes::le_u32(block, 4) & 1 != 0;
        let extended_u64 = |offset| {
            if extended {
                bytes::le_u64(block, offset)
            } else {
                0
            }
        };
        Some(Self {
            events: bytes::le_u64(block, 16),
            failed: [
                bytes::le_u64(block, 24),
                extended_u64(120),
                extended_u64(128),
                extended_u64(136),
            ],
            complete: bytes::le_u64(block, 32) == u64::MAX,
            reshaped: extended && (bytes::le_u32(block, 60) & 1 != 0 || extended_u64(96) != 0),
        })
    }

    /// Returns whether the image with this index failed.
    pub(crate) fn failed(&self, image: usize) -> bool {
        self.failed
            .get(image / 64)
            .is_some_and(|bits| (bits >> (image % 64)) & 1 != 0)
    }
}
