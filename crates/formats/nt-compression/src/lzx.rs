#[cfg(feature = "compress-lzx")]
mod compress;
mod decompress;

#[cfg(feature = "compress-lzx")]
pub use compress::{Compressor, compress, compress_bound};
pub use decompress::{decompress, decompress_lenient};

use crate::block::{base_positions, footer_bits};

/// LZX WIM window size (32 KB).
pub(super) const WINDOW_SIZE: usize = 32768;

/// Number of position slots for 32 KB window.
pub(super) const NUM_POSITION_SLOTS: usize = 30;

/// Main tree: 256 literals + `position_slots` * 8 length headers.
pub(super) const MAIN_TREE_SIZE: usize = 256 + NUM_POSITION_SLOTS * 8;

/// Magic file size for E8 pre/post-processing.
pub(super) const E8_FILE_SIZE: i32 = 12_000_000;

/// Position slot base offsets (first offset using each slot).
pub(super) const POSITION_BASE: [u32; NUM_POSITION_SLOTS] = base_positions();

/// Extra (footer) bits per position slot.
pub(super) const FOOTER_BITS: [u8; NUM_POSITION_SLOTS] = footer_bits();
