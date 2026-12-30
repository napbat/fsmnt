//! Shared canonical Huffman table decoder for XPRESS Huffman and LZX.
//!
//! Builds a table-based decoder from an array of per-symbol code
//! lengths. Codes up to `TABLE_BITS` in length use a direct lookup
//! table; longer codes fall back to a linked overflow table.

use crate::{Error, Result};

#[cfg(any(test, feature = "compress-xpress-huffman", feature = "compress-lzx"))]
mod encode;
#[cfg(any(feature = "lzx", feature = "lzxd", feature = "lzx-cab"))]
mod small;
#[cfg(any(test, feature = "lzxd", feature = "lzx-cab"))]
mod table;

#[cfg(any(feature = "compress-xpress-huffman", feature = "compress-lzx"))]
pub(crate) use encode::{HuffmanWorkspace, assign_canonical_codes_into, build_code_lengths_into};
#[cfg(any(feature = "lzx", feature = "lzxd", feature = "lzx-cab"))]
pub(crate) use small::SmallHuffmanTable;
#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub(crate) use table::HuffmanTable;

/// Maximum code length supported (LZX uses up to 16, XPRESS Huffman
/// up to 15). 16 covers both.
const MAX_CODE_LEN: usize = 16;

/// Reject tables with no symbols at all.
pub(crate) fn validate_lengths(lengths: &[u8]) -> Result<()> {
    let non_zero = lengths.iter().filter(|&&l| l > 0).count();
    if non_zero == 0 {
        return Err(Error::InvalidHuffmanTable {
            reason: "all code lengths are zero",
        });
    }
    Ok(())
}

/// Count how many symbols exist at each code length (`1..=MAX_CODE_LEN`).
///
/// `counts[0]` is always 0 -- symbols with length 0 are excluded.
pub(crate) fn count_per_length(lengths: &[u8]) -> [u32; MAX_CODE_LEN + 1] {
    let mut counts = [0u32; MAX_CODE_LEN + 1];
    for &len in lengths {
        let idx = usize::from(len);
        if idx > 0 && idx <= MAX_CODE_LEN {
            counts[idx] += 1;
        }
    }
    counts
}

/// Check that the code lengths do not oversubscribe the code space.
///
/// For a single-symbol tree we allow it (Kraft sum = 0.5 < 1.0).
pub(crate) fn validate_code_space(counts: &[u32; MAX_CODE_LEN + 1]) -> Result<()> {
    // Kraft inequality: sum(count[i] * 2^(max - i)) <= 2^max
    // We use max = MAX_CODE_LEN and work in integer units.
    let max = u32::try_from(MAX_CODE_LEN).expect("the maximum Huffman code length is 16");
    let mut kraft: u64 = 0;

    for (len, &count) in counts.iter().enumerate().skip(1) {
        if len > MAX_CODE_LEN {
            break;
        }
        kraft += u64::from(count)
            << (max - u32::try_from(len).expect("Huffman code lengths are at most 16 bits"));
    }

    let capacity = 1u64 << max;
    if kraft > capacity {
        return Err(Error::InvalidHuffmanTable {
            reason: "oversubscribed code space",
        });
    }
    Ok(())
}

/// Allocation-free iterator over canonical codes in symbol order.
pub(crate) struct CanonicalCodes<'a> {
    lengths: &'a [u8],
    next_code: [u32; MAX_CODE_LEN + 1],
    symbol: usize,
}

impl Iterator for CanonicalCodes<'_> {
    type Item = (usize, u32, u8);

    fn next(&mut self) -> Option<Self::Item> {
        while self.symbol < self.lengths.len() {
            let symbol = self.symbol;
            self.symbol += 1;
            let length = self.lengths[symbol];
            let index = usize::from(length);
            if index == 0 || index > MAX_CODE_LEN {
                continue;
            }
            let code = self.next_code[index];
            self.next_code[index] += 1;
            return Some((symbol, code, length));
        }
        None
    }
}

/// Iterate canonical `(symbol, code, length)` triples without allocating.
pub(crate) fn canonical_codes<'a>(
    lengths: &'a [u8],
    counts: &[u32; MAX_CODE_LEN + 1],
) -> CanonicalCodes<'a> {
    let mut next_code = [0_u32; MAX_CODE_LEN + 1];
    let mut code = 0_u32;
    for bits in 1..=MAX_CODE_LEN {
        code = (code + counts[bits - 1]) << 1;
        next_code[bits] = code;
    }
    CanonicalCodes {
        lengths,
        next_code,
        symbol: 0,
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use super::encode::{assign_canonical_codes, build_code_lengths};
    use super::table::HuffmanTable;
    use super::*;
    use crate::bitstream::BitReader;

    /// Helper: encode `symbols` using the given code lengths into a
    /// byte buffer suitable for `BitReader` (16-bit LE words,
    /// MSB-first bits). Returns the encoded bytes.
    fn encode_symbols(lengths: &[u8], symbols: &[u16]) -> Vec<u8> {
        let counts = count_per_length(lengths);
        let codes = assign_canonical_codes(lengths, &counts);

        let mut bits: Vec<u8> = Vec::new();
        let mut accum: u32 = 0;
        let mut accum_bits: u32 = 0;

        for &sym in symbols {
            let (code, len) = codes[sym as usize];
            accum = (accum << u32::from(len)) | code;
            accum_bits += u32::from(len);

            while accum_bits >= 16 {
                accum_bits -= 16;
                let word = u16::try_from(accum >> accum_bits)
                    .expect("the test encoder flushes one 16-bit word at a time");
                let le = word.to_le_bytes();
                bits.push(le[0]);
                bits.push(le[1]);
                accum &= (1u32 << accum_bits) - 1;
            }
        }

        // Flush remaining bits, padded with zeros.
        if accum_bits > 0 {
            let word = u16::try_from(accum << (16 - accum_bits))
                .expect("the final test-encoder accumulator contains at most 16 bits");
            let le = word.to_le_bytes();
            bits.push(le[0]);
            bits.push(le[1]);
        }

        bits
    }

    #[test]
    fn uniform_distribution() {
        // 8 symbols, each with code length 3 (2^3 = 8, perfect fit).
        let lengths = [3u8; 8];
        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid uniform tree");

        let symbols: Vec<u16> = (0..8).collect();
        let encoded = encode_symbols(&lengths, &symbols);
        let mut reader = BitReader::new(&encoded);

        for expected in 0u16..8 {
            let decoded = table.decode_symbol(&mut reader).expect("decode failed");
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn single_symbol_tree() {
        // Only symbol 0 has a non-zero length.
        let mut lengths = [0u8; 4];
        lengths[0] = 1;

        let table =
            HuffmanTable::from_code_lengths(&lengths, 11).expect("valid single-symbol tree");

        // Encode symbol 0 three times (code = 0, length = 1).
        let encoded = encode_symbols(&lengths, &[0, 0, 0]);
        let mut reader = BitReader::new(&encoded);

        for _ in 0..3 {
            let sym = table.decode_symbol(&mut reader).expect("decode failed");
            assert_eq!(sym, 0);
        }
    }

    #[test]
    fn skewed_distribution() {
        // Symbol 0: length 1 (most frequent)
        // Symbol 1: length 2
        // Symbol 2: length 3
        // Symbol 3: length 3
        // Kraft: 1/2 + 1/4 + 1/8 + 1/8 = 1.0 (valid)
        let lengths = [1u8, 2, 3, 3];
        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid skewed tree");

        let symbols = [0u16, 1, 2, 3, 0, 3, 2, 1, 0];
        let encoded = encode_symbols(&lengths, &symbols);
        let mut reader = BitReader::new(&encoded);

        for &expected in &symbols {
            let decoded = table.decode_symbol(&mut reader).expect("decode failed");
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn max_depth_tree() {
        // Build a tree where the maximum depth is 15 bits.
        // Symbols 0..14 get lengths 1..15 won't work because
        // Kraft = sum(2^(-i)) for i=1..15 < 1.0 and that's fine.
        // Instead, build a minimal tree that actually reaches depth
        // 15. Use lengths that sum to exactly 1.0 under Kraft.
        //
        // Simple approach: a degenerate left-skewed tree.
        // Symbol 0: len 1, symbol 1: len 2, ..., symbol 13: len 14,
        // symbol 14: len 15, symbol 15: len 15.
        let mut lengths = [0u8; 16];
        for i in 0u8..14 {
            lengths[i as usize] = i + 1;
        }
        lengths[14] = 15;
        lengths[15] = 15;

        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid max-depth tree");

        // Decode the two deepest symbols.
        let symbols = [14u16, 15, 0, 1];
        let encoded = encode_symbols(&lengths, &symbols);
        let mut reader = BitReader::new(&encoded);

        for &expected in &symbols {
            let decoded = table.decode_symbol(&mut reader).expect("decode failed");
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn max_depth_all_long_codes_decoded() {
        // Regression: multiple long codes sharing the same table prefix
        // must all be decodable. Previously the sentinel check used
        // symbol==0, which collided with overflow root index 0.
        let mut lengths = [0u8; 16];
        for i in 0u8..14 {
            lengths[i as usize] = i + 1;
        }
        lengths[14] = 15;
        lengths[15] = 15;

        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid tree");

        // Decode ALL symbols including the long codes (11-15).
        let symbols: Vec<u16> = (0..16).collect();
        let encoded = encode_symbols(&lengths, &symbols);
        let mut reader = BitReader::new(&encoded);

        for expected in 0u16..16 {
            let decoded = table
                .decode_symbol(&mut reader)
                .unwrap_or_else(|e| panic!("failed to decode symbol {expected}: {e}"));
            assert_eq!(decoded, expected, "mismatch at symbol {expected}");
        }
    }

    #[test]
    fn invalid_tree_oversubscribed() {
        // Two symbols each with length 1 → codes 0 and 1 → Kraft =
        // 0.5 + 0.5 = 1.0. That's valid.
        // Three symbols with length 1 → Kraft = 1.5 → oversubscribed.
        let lengths = [1u8, 1, 1];
        let result = HuffmanTable::from_code_lengths(&lengths, 11);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("oversubscribed"),
            "expected oversubscribed error, got: {msg}"
        );
    }

    #[test]
    fn invalid_tree_all_zero_lengths() {
        let lengths = [0u8; 16];
        let result = HuffmanTable::from_code_lengths(&lengths, 11);
        assert!(result.is_err());
        let err = result.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("zero"), "expected all-zero error, got: {msg}");
    }

    #[test]
    fn missing_code_without_short_codes_is_an_error() {
        // The only code is longer than the direct table, so no short entry
        // can fill the unused slots.
        let mut lengths = [0u8; 256];
        lengths[0x41] = 12;
        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("undersubscribed table");

        let mut valid = BitReader::new(&[0, 0]);
        assert_eq!(
            table.decode_symbol(&mut valid).expect("the only code"),
            0x41
        );

        let mut missing = BitReader::new(&[0xFF, 0xFF]);
        table
            .decode_symbol(&mut missing)
            .expect_err("no code starts with a set bit");
    }

    #[test]
    fn decode_known_sequence() {
        // 4 symbols with known canonical codes:
        //   sym 0: len 2 -> code 00
        //   sym 1: len 2 -> code 01
        //   sym 2: len 2 -> code 10
        //   sym 3: len 2 -> code 11
        let lengths = [2u8, 2, 2, 2];
        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid tree");

        // Manually build bitstream: symbols [3, 0, 2, 1]
        // codes: 11, 00, 10, 01 = 1100_1001 as 8 bits.
        // BitReader loads 16-bit LE words MSB-first, so place
        // these 8 bits at the top of a 16-bit word:
        // 1100_1001_0000_0000 = 0xC900, LE bytes: [0x00, 0xC9].
        // Pad with an extra word so ensure_bits(11) can refill
        // when fewer than 11 bits remain in the accumulator.
        let data = [0x00u8, 0xC9, 0x00, 0x00];
        let mut reader = BitReader::new(&data);

        let expected = [3u16, 0, 2, 1];
        for &exp in &expected {
            let sym = table.decode_symbol(&mut reader).expect("decode failed");
            assert_eq!(sym, exp);
        }
    }

    // -- build_code_lengths tests -----------------------------------------

    #[test]
    fn build_uniform_distribution() {
        // 8 symbols, equal frequency → all should get length 3.
        let freqs = [10u32; 8];
        let lengths = build_code_lengths(&freqs, 15);
        for &l in &lengths {
            assert_eq!(l, 3);
        }
        // Verify decodable
        HuffmanTable::from_code_lengths(&lengths, 11).expect("valid table");
    }

    #[test]
    fn build_power_of_two_skew() {
        // Frequencies that form a natural Huffman tree.
        let freqs = [8u32, 4, 2, 1, 1, 0, 0, 0];
        let lengths = build_code_lengths(&freqs, 15);
        assert_eq!(lengths[0], 1); // most frequent
        assert_eq!(lengths[1], 2);
        assert_eq!(lengths[2], 3);
        assert_eq!(lengths[3], 4);
        assert_eq!(lengths[4], 4);
        assert_eq!(lengths[5], 0); // zero freq
        HuffmanTable::from_code_lengths(&lengths, 11).expect("valid table");
    }

    #[test]
    fn build_single_symbol() {
        let freqs = [0u32, 0, 0, 100, 0];
        let lengths = build_code_lengths(&freqs, 15);
        // The real symbol gets codelen 1.
        assert_eq!(lengths[3], 1);
        // A dummy symbol (the first available, index 0) also gets
        // codelen 1 to form a complete Huffman tree.
        assert_eq!(lengths[0], 1);
        // All other symbols are still 0.
        for (i, &l) in lengths.iter().enumerate() {
            if i != 0 && i != 3 {
                assert_eq!(l, 0, "symbol {i} should be 0");
            }
        }
        // Verify decodable.
        HuffmanTable::from_code_lengths(&lengths, 11).expect("valid table");
    }

    #[test]
    fn build_all_zero_frequencies() {
        let freqs = [0u32; 16];
        let lengths = build_code_lengths(&freqs, 15);
        assert!(lengths.iter().all(|&l| l == 0));
    }

    #[test]
    fn build_max_bits_constraint() {
        // Many symbols with wildly varying frequencies → natural tree
        // would be deep. Constrain to 4 bits max.
        let mut freqs = [0u32; 32];
        freqs[0] = 100_000;
        freqs[1] = 1;
        freqs[2] = 1;
        freqs[3] = 1;
        freqs[4] = 1;
        freqs[5] = 1;
        freqs[6] = 1;
        freqs[7] = 1;
        let lengths = build_code_lengths(&freqs, 4);
        for &l in &lengths {
            assert!(l <= 4, "code length {l} exceeds max_bits 4");
        }
        // Verify Kraft inequality holds
        let counts = count_per_length(&lengths);
        validate_code_space(&counts).expect("valid code space");
    }

    #[test]
    fn build_roundtrip_with_huffman_table() {
        // Build lengths, create a HuffmanTable, encode, and decode.
        let freqs = [50u32, 30, 20, 10, 5, 3, 2, 1];
        let lengths = build_code_lengths(&freqs, 15);
        let table = HuffmanTable::from_code_lengths(&lengths, 11).expect("valid table");

        let symbols: Vec<u16> = (0..8).collect();
        let encoded = encode_symbols(&lengths, &symbols);
        let mut reader = BitReader::new(&encoded);

        for expected in 0u16..8 {
            let decoded = table
                .decode_symbol(&mut reader)
                .unwrap_or_else(|e| panic!("failed to decode symbol {expected}: {e}"));
            assert_eq!(decoded, expected);
        }
    }
}
