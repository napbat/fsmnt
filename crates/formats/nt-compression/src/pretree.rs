//! The delta-coded code lengths that every LZX variant puts before its trees.

use crate::bitstream::BitReader;
use crate::huffman::SmallHuffmanTable;
use crate::{Error, Result};

/// Number of pre-tree symbols.
pub(crate) const PRE_TREE_SIZE: usize = 20;
/// Width of each pre-tree code length in the stream.
pub(crate) const PRE_TREE_CODE_BITS: u32 = 4;
/// Number of code lengths (0 to 16). It is the modulus of the delta coding.
pub(crate) const NUM_CODE_LENGTHS: u32 = 17;

/// Pre-tree symbol 17: short run of zeros (4-19).
pub(crate) const PRETREE_ZERO_SHORT: u8 = 17;
/// Pre-tree symbol 18: long run of zeros (20-51).
pub(crate) const PRETREE_ZERO_LONG: u8 = 18;
/// Pre-tree symbol 19: repeated delta value (4-5 copies).
const PRETREE_REPEAT: u8 = 19;

/// Base count for short zero runs (symbol 17) and repeats (symbol 19).
pub(crate) const SHORT_RUN_BASE: usize = 4;
/// Extra bits for short zero run length (symbol 17).
pub(crate) const SHORT_RUN_BITS: u32 = 4;
/// Base count for long zero runs (symbol 18).
pub(crate) const LONG_RUN_BASE: usize = 20;
/// Extra bits for long zero run length (symbol 18).
pub(crate) const LONG_RUN_BITS: u32 = 5;
/// Extra bits for repeat count (symbol 19).
const REPEAT_BITS: u32 = 1;

/// Read a pre-tree, and use it to decode code lengths.
///
/// `lens` holds the lengths of the previous block, which the deltas apply to.
///
/// # Errors
///
/// Returns an error if the input ends, the pre-tree is invalid, or a symbol
/// has no meaning at its position.
pub(crate) fn decode_pretree_delta(
    reader: &mut BitReader<'_>,
    lens: &mut [u8],
    pre_table: &mut SmallHuffmanTable<PRE_TREE_SIZE>,
) -> Result<()> {
    let mut pre_lens = [0u8; PRE_TREE_SIZE];
    for pl in &mut pre_lens {
        *pl = u8::try_from(reader.read_bits(PRE_TREE_CODE_BITS)?)
            .expect("pre-tree code lengths are encoded in four bits");
    }
    pre_table.rebuild(&pre_lens)?;
    decode_code_lengths(reader, pre_table, lens)
}

/// Decode code lengths with a pre-tree.
///
/// Pre-tree symbol meanings:
/// - 0..=16: delta from previous length:
///   `new = (old - code + NUM_CODE_LENGTHS) % NUM_CODE_LENGTHS`
/// - `PRETREE_ZERO_SHORT` (17): read `SHORT_RUN_BITS` bits, run =
///   value + `SHORT_RUN_BASE`; fill that many zeros
/// - `PRETREE_ZERO_LONG` (18): read `LONG_RUN_BITS` bits, run =
///   value + `LONG_RUN_BASE`; fill that many zeros
/// - `PRETREE_REPEAT` (19): read `REPEAT_BITS` bit, run = value +
///   `SHORT_RUN_BASE`; decode one more pre-tree symbol for the
///   delta, then fill `run` positions with that length
fn decode_code_lengths(
    reader: &mut BitReader<'_>,
    pre_table: &SmallHuffmanTable<PRE_TREE_SIZE>,
    lens: &mut [u8],
) -> Result<()> {
    let mut i = 0;
    while i < lens.len() {
        let symbol = pre_table.decode_symbol(reader)?;
        let (run, length) = if symbol == u16::from(PRETREE_ZERO_SHORT) {
            let run = reader.read_bits(SHORT_RUN_BITS)? as usize + SHORT_RUN_BASE;
            (run, 0)
        } else if symbol == u16::from(PRETREE_ZERO_LONG) {
            let run = reader.read_bits(LONG_RUN_BITS)? as usize + LONG_RUN_BASE;
            (run, 0)
        } else if symbol == u16::from(PRETREE_REPEAT) {
            let run = reader.read_bits(REPEAT_BITS)? as usize + SHORT_RUN_BASE;
            let delta = pre_table.decode_symbol(reader)?;
            (run, apply_delta(reader, lens[i], delta)?)
        } else {
            (1, apply_delta(reader, lens[i], symbol)?)
        };
        let end = (i + run).min(lens.len());
        lens[i..end].fill(length);
        i = end;
    }
    Ok(())
}

/// Return the code length that `delta` makes from the previous length.
///
/// A symbol above 16 is a run, not a delta. A malformed stream can put one
/// after `PRETREE_REPEAT`.
#[inline]
fn apply_delta(reader: &BitReader<'_>, old: u8, delta: u16) -> Result<u8> {
    NUM_CODE_LENGTHS
        .checked_sub(u32::from(delta))
        .filter(|&complement| complement > 0)
        .and_then(|complement| u8::try_from((u32::from(old) + complement) % NUM_CODE_LENGTHS).ok())
        .ok_or_else(|| Error::InvalidData {
            offset: reader.position(),
            reason: alloc::string::String::from("LZX pre-tree run symbol in place of a delta"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_bitwriter::BitWriter;

    /// Start a stream with a pre-tree that codes `first` as 0 and `second` as 1.
    fn two_symbol_pretree(first: u8, second: u8) -> BitWriter {
        let mut writer = BitWriter::new();
        for symbol in 0..PRE_TREE_SIZE {
            let used = symbol == usize::from(first) || symbol == usize::from(second);
            writer.write_bits(u32::from(used), PRE_TREE_CODE_BITS);
        }
        writer
    }

    fn decode(writer: BitWriter, lens: &mut [u8]) -> Result<()> {
        let data = writer.into_data();
        let mut reader = BitReader::new(&data);
        reader.set_zero_fill(true);
        decode_pretree_delta(&mut reader, lens, &mut SmallHuffmanTable::new())
    }

    #[test]
    fn repeat_applies_one_delta_to_the_run() {
        let mut writer = two_symbol_pretree(1, PRETREE_REPEAT);
        writer.write_bits(1, 1); // repeat
        writer.write_bits(1, REPEAT_BITS); // five times
        writer.write_bits(0, 1); // delta 1
        writer.write_bits(0, 1); // delta 1 for the last length

        let mut lens = [0, 9, 9, 9, 9, 3];
        decode(writer, &mut lens).expect("a valid repeat");
        assert_eq!(lens, [16, 16, 16, 16, 16, 2]);
    }

    #[test]
    fn repeat_of_a_run_symbol_is_an_error() {
        for run_symbol in [PRETREE_ZERO_SHORT, PRETREE_ZERO_LONG] {
            let mut writer = two_symbol_pretree(run_symbol, PRETREE_REPEAT);
            writer.write_bits(1, 1); // repeat
            writer.write_bits(0, REPEAT_BITS);
            writer.write_bits(0, 1); // the run symbol, where a delta belongs

            let error = decode(writer, &mut [0; 8]).expect_err("a run symbol is not a delta");
            assert!(matches!(error, Error::InvalidData { .. }), "{error}");
        }
    }
}
