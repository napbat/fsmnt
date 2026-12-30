//! The block format that the LZX variants share.

#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub(crate) mod decoder;

/// Length tree size (249 symbols).
pub(crate) const LENGTH_TREE_SIZE: usize = 249;

/// Aligned offset tree size (8 symbols).
pub(crate) const ALIGNED_TREE_SIZE: usize = 8;

/// Aligned offset codes are 3 bits max.
pub(crate) const ALIGNED_CODE_BITS: u32 = 3;

/// Match offsets are stored as offset + 2 (to distinguish from
/// repeat offset codes 0, 1, 2).
pub(crate) const OFFSET_ADJUSTMENT: u32 = 2;

/// Minimum match length.
pub(crate) const MIN_MATCH_LEN: usize = 2;

/// Number of length headers encoded per position slot.
pub(crate) const LEN_HEADER_COUNT: usize = 8;

/// Block types signaled in the bitstream.
pub(crate) const BLOCK_VERBATIM: u32 = 1;
pub(crate) const BLOCK_ALIGNED: u32 = 2;
pub(crate) const BLOCK_UNCOMPRESSED: u32 = 3;

/// Extra (footer) bits of each position slot.
pub(crate) const fn footer_bits<const SLOTS: usize>() -> [u8; SLOTS] {
    let mut table = [0; SLOTS];
    let mut slot = 0;
    while slot < SLOTS {
        table[slot] = footer_bits_for_slot(slot);
        slot += 1;
    }
    table
}

/// Base offset (first offset) of each position slot.
pub(crate) const fn base_positions<const SLOTS: usize>() -> [u32; SLOTS] {
    let mut table = [0; SLOTS];
    let mut slot = 1;
    while slot < SLOTS {
        table[slot] = table[slot - 1] + (1 << footer_bits_for_slot(slot - 1));
        slot += 1;
    }
    table
}

/// Compute footer bits for a position slot.
///
/// Slots 0-1: 0 bits. Slots 2-37: `slot / 2 - 1`. Slots 38+: 17.
#[expect(
    clippy::cast_possible_truncation,
    reason = "only slots 2 through 37 reach the cast, so slot / 2 - 1 is at most 17"
)]
const fn footer_bits_for_slot(slot: usize) -> u8 {
    if slot < 2 {
        0
    } else if slot < 38 {
        (slot / 2 - 1) as u8
    } else {
        17
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn footer_bits_spec_table() {
        assert_eq!(footer_bits_for_slot(0), 0);
        assert_eq!(footer_bits_for_slot(1), 0);
        assert_eq!(footer_bits_for_slot(2), 0);
        assert_eq!(footer_bits_for_slot(3), 0);
        assert_eq!(footer_bits_for_slot(4), 1);
        assert_eq!(footer_bits_for_slot(5), 1);
        assert_eq!(footer_bits_for_slot(6), 2);
        assert_eq!(footer_bits_for_slot(30), 14);
        assert_eq!(footer_bits_for_slot(34), 16);
        assert_eq!(footer_bits_for_slot(36), 17);
        assert_eq!(footer_bits_for_slot(37), 17);
        assert_eq!(footer_bits_for_slot(38), 17);
        assert_eq!(footer_bits_for_slot(49), 17);
        assert_eq!(footer_bits_for_slot(289), 17);
    }

    #[test]
    fn slot_tables_cover_each_window() {
        const BASES: [u32; 290] = base_positions();
        const FOOTERS: [u8; 290] = footer_bits();

        assert_eq!(BASES[0], 0);
        assert_eq!(BASES[3], 3);
        assert_eq!(BASES[4], 4);
        assert_eq!(BASES[6], 8);
        for (slots, window) in [
            (30, 32_768),
            (34, 131_072),
            (50, 2_097_152),
            (290, 33_554_432),
        ] {
            let range_end = BASES[slots - 1] + (1u32 << FOOTERS[slots - 1]) - 1;
            assert!(range_end >= window - 1);
        }
    }
}
