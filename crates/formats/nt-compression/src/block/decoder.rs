//! The block decoder that CAB LZX and LZXD share.

use crate::Result;
use crate::bitstream::BitReader;
use crate::e8::undo_e8_preprocessing;
use crate::error::{err_invalid_data, err_output_too_small};
use crate::huffman::{HuffmanTable, SmallHuffmanTable};
use crate::pretree::{PRE_TREE_SIZE, decode_pretree_delta};

use super::{
    ALIGNED_CODE_BITS, ALIGNED_TREE_SIZE, BLOCK_ALIGNED, BLOCK_UNCOMPRESSED, BLOCK_VERBATIM,
    LEN_HEADER_COUNT, LENGTH_TREE_SIZE, MIN_MATCH_LEN, OFFSET_ADJUSTMENT, base_positions,
    footer_bits,
};

/// Uncompressed bytes that the E8 translation handles at a time.
const E8_FRAME_SIZE: usize = 32768;

/// Position slots of the largest window (32 MB, LZXD).
const MAX_POSITION_SLOTS: usize = 290;

static BASE_POSITION: [u32; MAX_POSITION_SLOTS] = base_positions();
static FOOTER_BITS: [u8; MAX_POSITION_SLOTS] = footer_bits();

/// The points where CAB LZX and LZXD blocks differ.
pub(crate) trait Variant {
    /// Error text for a block type that the format does not define.
    const INVALID_BLOCK_TYPE: &'static str;

    /// Read the part of a match length that follows the offset.
    fn extend_length(_reader: &mut BitReader<'_>, length: usize) -> Result<usize> {
        Ok(length)
    }

    /// Check an uncompressed block of `count` bytes before the copy starts.
    fn check_uncompressed(&self, _reader: &BitReader<'_>, _count: usize) -> Result<()> {
        Ok(())
    }

    /// Copy a match to `output[out_pos..out_pos + length]`, which is in bounds.
    ///
    /// `input_pos` is the input position for an error.
    fn copy_match(
        &self,
        output: &mut [u8],
        out_pos: usize,
        offset: usize,
        length: usize,
        input_pos: usize,
    ) -> Result<()>;
}

/// Decoder state that persists across the blocks of a stream.
pub(crate) struct BlockDecoder<V> {
    variant: V,
    /// Current output position.
    pub out_pos: usize,
    /// File size of the E8 translation, if the stream header enables it.
    e8_file_size: Option<i32>,
    /// Repeat offset queue (R0, R1, R2).
    repeat_offsets: [u32; 3],
    /// Main tree code lengths (carried across blocks).
    main_lens: [u8; 256 + MAX_POSITION_SLOTS * LEN_HEADER_COUNT],
    /// Main tree size for the window of the stream.
    main_tree_size: usize,
    /// Length tree code lengths (carried across blocks).
    length_lens: [u8; LENGTH_TREE_SIZE],
    // Lookup buffers retained and rebuilt across blocks.
    pre_table: SmallHuffmanTable<PRE_TREE_SIZE>,
    main_table: HuffmanTable,
    length_table: HuffmanTable,
    aligned_table: HuffmanTable,
}

impl<V: Variant> BlockDecoder<V> {
    pub fn new(variant: V, position_slots: usize) -> Self {
        Self {
            variant,
            out_pos: 0,
            e8_file_size: None,
            repeat_offsets: [1; 3],
            main_lens: [0; 256 + MAX_POSITION_SLOTS * LEN_HEADER_COUNT],
            main_tree_size: 256 + position_slots * LEN_HEADER_COUNT,
            length_lens: [0; LENGTH_TREE_SIZE],
            pre_table: SmallHuffmanTable::default(),
            main_table: HuffmanTable::default(),
            length_table: HuffmanTable::default(),
            aligned_table: HuffmanTable::default(),
        }
    }

    /// Parse the stream header (E8 translation flag + optional file size).
    pub fn read_header(&mut self, reader: &mut BitReader<'_>) -> Result<()> {
        if reader.read_bits(1)? == 1 {
            let high = reader.read_bits(16)?;
            let low = reader.read_bits(16)?;
            self.e8_file_size = Some(((high << 16) | low).cast_signed());
        }
        Ok(())
    }

    /// Undo the E8 translation of the decoded output.
    ///
    /// Call this one time, after the last block. A match reads the window as it
    /// was before the translation, so an earlier call would corrupt the output.
    /// After an error, an incomplete frame keeps the translated addresses.
    pub fn undo_e8(&self, output: &mut [u8]) {
        let Some(file_size) = self.e8_file_size else {
            return;
        };
        for (index, frame) in output.chunks_mut(E8_FRAME_SIZE).enumerate() {
            let start = index * E8_FRAME_SIZE;
            if start + frame.len() > self.out_pos {
                break;
            }
            let start = i64::try_from(start).expect("a slice offset fits in i64");
            undo_e8_preprocessing(frame, file_size, start);
        }
    }

    /// Decode a single block (verbatim, aligned, or uncompressed).
    ///
    /// The block ends at `limit` at the latest. `limit` is at most
    /// `output.len()`.
    pub fn decode_block(
        &mut self,
        reader: &mut BitReader<'_>,
        output: &mut [u8],
        limit: usize,
    ) -> Result<()> {
        let block_type = reader.read_bits(3)?;
        let block_size = reader.read_bits(24)? as usize;
        let block_end = (self.out_pos + block_size).min(limit);

        match block_type {
            BLOCK_VERBATIM => {
                self.read_main_and_length_trees(reader)?;
                self.decode_compressed(reader, output, block_end, false)
            }
            BLOCK_ALIGNED => {
                self.read_aligned_tree(reader)?;
                self.read_main_and_length_trees(reader)?;
                self.decode_compressed(reader, output, block_end, true)
            }
            BLOCK_UNCOMPRESSED => self.decode_uncompressed(reader, output, block_end),
            _ => Err(err_invalid_data(reader.position(), V::INVALID_BLOCK_TYPE)),
        }
    }

    fn read_aligned_tree(&mut self, reader: &mut BitReader<'_>) -> Result<()> {
        let mut lens = [0u8; ALIGNED_TREE_SIZE];
        for len in &mut lens {
            *len = u8::try_from(reader.read_bits(ALIGNED_CODE_BITS)?)
                .expect("aligned-tree code lengths are encoded in three bits");
        }
        self.aligned_table.rebuild(&lens, 7)
    }

    fn read_main_and_length_trees(&mut self, reader: &mut BitReader<'_>) -> Result<()> {
        let main_lens = &mut self.main_lens[..self.main_tree_size];
        let (literals, matches) = main_lens.split_at_mut(256);
        decode_pretree_delta(reader, literals, &mut self.pre_table)?;
        decode_pretree_delta(reader, matches, &mut self.pre_table)?;
        decode_pretree_delta(reader, &mut self.length_lens, &mut self.pre_table)?;

        self.main_table.rebuild(main_lens, 11)?;
        // An encoder writes no length code when no match needs one.
        self.length_table.rebuild_or_empty(&self.length_lens, 9)
    }

    fn decode_compressed(
        &mut self,
        reader: &mut BitReader<'_>,
        output: &mut [u8],
        block_end: usize,
        aligned: bool,
    ) -> Result<()> {
        while self.out_pos < block_end {
            let symbol = self.main_table.decode_symbol(reader)?;
            if let Ok(literal) = u8::try_from(symbol) {
                output[self.out_pos] = literal;
                self.out_pos += 1;
                continue;
            }

            let (offset, length) = self.decode_match(reader, usize::from(symbol) - 256, aligned)?;
            let match_end = self.out_pos + length;
            if match_end > block_end {
                return Err(err_output_too_small(match_end, output.len()));
            }
            self.variant
                .copy_match(output, self.out_pos, offset, length, reader.position())?;
            self.out_pos = match_end;
        }
        Ok(())
    }

    /// Decode the offset and the length of a match.
    fn decode_match(
        &mut self,
        reader: &mut BitReader<'_>,
        match_code: usize,
        aligned: bool,
    ) -> Result<(usize, usize)> {
        let length_header = match_code % LEN_HEADER_COUNT;
        let length = if length_header < 7 {
            length_header + MIN_MATCH_LEN
        } else {
            7 + usize::from(self.length_table.decode_symbol(reader)?) + MIN_MATCH_LEN
        };
        let offset = self.decode_offset(reader, match_code / LEN_HEADER_COUNT, aligned)?;
        Ok((offset as usize, V::extend_length(reader, length)?))
    }

    /// Decode a match offset, and move it to the front of the repeat queue.
    fn decode_offset(
        &mut self,
        reader: &mut BitReader<'_>,
        position_slot: usize,
        aligned: bool,
    ) -> Result<u32> {
        match position_slot {
            0 => {}
            1 => self.repeat_offsets.swap(0, 1),
            2 => self.repeat_offsets.swap(0, 2),
            _ => {
                let extra = u32::from(FOOTER_BITS[position_slot]);
                let footer = if aligned && extra >= ALIGNED_CODE_BITS {
                    let verbatim = reader.read_bits(extra - ALIGNED_CODE_BITS)?;
                    let low = u32::from(self.aligned_table.decode_symbol(reader)?);
                    (verbatim << ALIGNED_CODE_BITS) + low
                } else {
                    reader.read_bits(extra)?
                };
                // The base of slot 3 is 3, so the subtraction cannot wrap.
                let offset = BASE_POSITION[position_slot] + footer - OFFSET_ADJUSTMENT;
                let [r0, r1, _] = self.repeat_offsets;
                self.repeat_offsets = [offset, r0, r1];
            }
        }
        Ok(self.repeat_offsets[0])
    }

    fn decode_uncompressed(
        &mut self,
        reader: &mut BitReader<'_>,
        output: &mut [u8],
        block_end: usize,
    ) -> Result<()> {
        reader.align_to_u16();
        for offset in &mut self.repeat_offsets {
            *offset = reader.read_u32_le()?;
        }

        let count = block_end - self.out_pos;
        self.variant.check_uncompressed(reader, count)?;
        while self.out_pos < block_end {
            output[self.out_pos] = reader.read_raw_byte()?;
            self.out_pos += 1;
        }

        // Re-align if the raw byte count was odd.
        if !count.is_multiple_of(2) {
            reader.read_raw_byte()?;
        }
        Ok(())
    }
}

/// Copy `length` bytes within the output buffer from
/// `out_pos - offset` to `out_pos`. Handles overlapping copies.
pub(crate) fn copy_within_output(output: &mut [u8], out_pos: usize, offset: usize, length: usize) {
    let src_start = out_pos - offset;
    if offset >= length {
        output.copy_within(src_start..src_start + length, out_pos);
    } else {
        for i in 0..length {
            output[out_pos + i] = output[src_start + i];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_within_output_non_overlapping() {
        let mut buf = [0u8; 20];
        buf[0..5].copy_from_slice(b"HELLO");
        copy_within_output(&mut buf, 10, 10, 5);
        assert_eq!(&buf[10..15], b"HELLO");
    }

    #[test]
    fn copy_within_output_overlapping() {
        // offset=1, length=5: repeats last byte 5 times.
        let mut buf = [0u8; 10];
        buf[0] = b'A';
        copy_within_output(&mut buf, 1, 1, 5);
        assert_eq!(&buf[1..6], b"AAAAA");
    }
}
