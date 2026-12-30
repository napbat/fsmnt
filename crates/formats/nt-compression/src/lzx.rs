#[cfg(feature = "compress-lzx")]
mod compress;
mod decompress;

#[cfg(feature = "compress-lzx")]
pub use compress::{Compressor, compress, compress_bound};
pub use decompress::{decompress, decompress_lenient};

/// LZX WIM window size (32 KB).
pub(super) const WINDOW_SIZE: usize = 32768;

/// Number of position slots for 32 KB window.
pub(super) const NUM_POSITION_SLOTS: usize = 30;

/// Main tree: 256 literals + `position_slots` * 8 length headers.
pub(super) const MAIN_TREE_SIZE: usize = 256 + NUM_POSITION_SLOTS * 8;

/// Length tree size (249 symbols).
pub(super) const LENGTH_TREE_SIZE: usize = 249;

/// Aligned offset tree size (8 symbols).
pub(super) const ALIGNED_TREE_SIZE: usize = 8;

// -- Pre-tree delta protocol symbols and parameters -------

/// Aligned offset codes are 3 bits max.
pub(super) const ALIGNED_CODE_BITS: u32 = 3;

/// Magic file size for E8 pre/post-processing.
pub(super) const E8_FILE_SIZE: i32 = 12_000_000;

/// Match offsets are stored as offset + 2 (to distinguish from
/// repeat offset codes 0, 1, 2).
pub(super) const OFFSET_ADJUSTMENT: u32 = 2;

/// Minimum match length in LZX.
pub(super) const MIN_MATCH_LEN: usize = 2;

/// Number of length headers encoded per position slot.
pub(super) const LEN_HEADER_COUNT: usize = 8;

/// Block types signaled in the bitstream.
pub(super) const BLOCK_VERBATIM: u32 = 1;
pub(super) const BLOCK_ALIGNED: u32 = 2;
pub(super) const BLOCK_UNCOMPRESSED: u32 = 3;

/// Position slot base offsets (first offset using each slot).
pub(super) const POSITION_BASE: [u32; NUM_POSITION_SLOTS] = {
    let mut table = [0u32; NUM_POSITION_SLOTS];
    let mut i = 1;
    while i < NUM_POSITION_SLOTS {
        table[i] = table[i - 1] + (1 << footer_bits_const(i - 1));
        i += 1;
    }
    table
};

/// Extra (footer) bits per position slot.
pub(super) const FOOTER_BITS: [u8; NUM_POSITION_SLOTS] = {
    let mut table = [0u8; NUM_POSITION_SLOTS];
    let mut i = 0;
    while i < NUM_POSITION_SLOTS {
        table[i] = footer_bits_const(i);
        i += 1;
    }
    table
};

/// Compute footer bits for a position slot (const-compatible).
#[expect(
    clippy::cast_possible_truncation,
    reason = "the caller supplies one of 50 position slots, so slot / 2 - 1 is at most 23"
)]
pub(super) const fn footer_bits_const(slot: usize) -> u8 {
    if slot < 2 { 0 } else { (slot / 2 - 1) as u8 }
}
