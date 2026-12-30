//! LZX CAB-variant decompression.
//!
//! Implements the LZX algorithm as used in Microsoft Cabinet (.cab)
//! files, MSI installers, and Windows Update packages. This variant
//! supports configurable window sizes (32 KB – 2 MB), inter-block
//! Huffman tree deltas, and E8 x86 CALL preprocessing.

use crate::bitstream::BitReader;
use crate::block::decoder::{BlockDecoder, Variant, copy_within_output};
use crate::e8::undo_e8_preprocessing;
use crate::error::{err_input_truncated, err_invalid_data};
use crate::{LenientResult, Result};

use super::WindowSize;

/// E8 post-processing frame size (32 KB).
const E8_FRAME_SIZE: usize = 32768;

/// Decompress CAB LZX data in strict mode.
///
/// `input` is the raw LZX bitstream (concatenated from CFDATA records
/// if applicable). `output` must be pre-allocated to the expected
/// decompressed size. `window_size` must match the value from the
/// CAB folder header.
///
/// Returns the number of bytes written to `output`.
///
/// # Errors
///
/// Returns an error when the bitstream is malformed or references data
/// outside the configured CAB window.
pub fn decompress(input: &[u8], output: &mut [u8], window_size: WindowSize) -> Result<usize> {
    let mut ctx = DecompressCtx::new(input, window_size);
    ctx.run(output)?;
    Ok(ctx.decoder.out_pos)
}

/// Decompress CAB LZX data in lenient (forensic) mode.
///
/// Zero-fills the output buffer upfront, then decompresses as far
/// as possible. On errors the damaged region stays zeroed and
/// `had_errors` is set.
pub fn decompress_lenient(
    input: &[u8],
    output: &mut [u8],
    window_size: WindowSize,
) -> LenientResult {
    output.fill(0);
    let mut ctx = DecompressCtx::new(input, window_size);
    let had_errors = ctx.run(output).is_err();
    LenientResult {
        bytes_written: ctx.decoder.out_pos,
        had_errors,
    }
}

struct Cab<'a> {
    /// Raw input bytes (full stream).
    input: &'a [u8],
}

impl Variant for Cab<'_> {
    const INVALID_BLOCK_TYPE: &'static str = "CAB LZX invalid block type";

    fn check_uncompressed(&self, reader: &BitReader<'_>, count: usize) -> Result<()> {
        let available = self.input.len().saturating_sub(reader.position());
        if count > available {
            return Err(err_input_truncated(reader.position(), count, available));
        }
        Ok(())
    }

    fn copy_match(
        &self,
        output: &mut [u8],
        out_pos: usize,
        offset: usize,
        length: usize,
        input_pos: usize,
    ) -> Result<()> {
        if offset == 0 || offset > out_pos {
            return Err(err_invalid_data(
                input_pos,
                "CAB LZX match offset exceeds output position",
            ));
        }
        copy_within_output(output, out_pos, offset, length);
        Ok(())
    }
}

struct DecompressCtx<'a> {
    /// `BitReader` over the input stream.
    reader: BitReader<'a>,
    decoder: BlockDecoder<Cab<'a>>,
    /// Start of the current E8 frame in the output buffer.
    e8_frame_start: usize,
}

impl<'a> DecompressCtx<'a> {
    fn new(input: &'a [u8], window_size: WindowSize) -> Self {
        let mut reader = BitReader::new(input);
        reader.set_zero_fill(true);
        Self {
            reader,
            decoder: BlockDecoder::new(Cab { input }, window_size.position_slots()),
            e8_frame_start: 0,
        }
    }

    /// Run decompression across all blocks in the stream.
    fn run(&mut self, output: &mut [u8]) -> Result<()> {
        self.decoder.read_header(&mut self.reader)?;
        let limit = output.len();
        while self.decoder.out_pos < limit {
            self.decoder.decode_block(&mut self.reader, output, limit)?;
            self.undo_e8_frames(output);
        }
        Ok(())
    }

    /// Apply E8 post-processing to each 32 KB frame that is complete, and to
    /// the partial frame at the end of the output.
    fn undo_e8_frames(&mut self, output: &mut [u8]) {
        let Some(file_size) = self.decoder.e8_file_size else {
            return;
        };
        let out_pos = self.decoder.out_pos;
        while self.e8_frame_start < out_pos {
            let frame_end = (self.e8_frame_start + E8_FRAME_SIZE).min(output.len());
            if frame_end > out_pos {
                return;
            }
            undo_e8_preprocessing(
                &mut output[self.e8_frame_start..frame_end],
                file_size,
                i64::try_from(self.e8_frame_start).expect("a slice offset fits in i64"),
            );
            self.e8_frame_start = frame_end;
        }
    }
}

#[cfg(test)]
mod tests;
