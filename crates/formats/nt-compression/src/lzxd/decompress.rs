//! LZXD (LZX DELTA) decompression.
//!
//! Implements the LZXD algorithm as specified in [MS-PATCH] v14.1.
//! LZXD extends LZX with reference data support (delta compression),
//! variable window sizes (128 KB – 32 MB), and match lengths up to
//! 32,768 bytes.

use crate::bitstream::BitReader;
use crate::block::decoder::{BlockDecoder, Variant, copy_within_output};
use crate::error::{err_input_truncated, err_invalid_data};
use crate::{Error, LenientResult, Result};

use super::WindowSize;

/// Uncompressed bytes per chunk (except possibly the last).
const CHUNK_SIZE: usize = 32768;

/// Decompress LZXD data in strict mode.
///
/// `input` is the LZXD compressed byte stream including 16-bit
/// chunk-size prefixes. `output` must be pre-allocated to the
/// expected decompressed size. `window_size` and `reference_data`
/// must match the values used during compression.
///
/// Returns the number of bytes written to `output`.
///
/// # Errors
///
/// Returns an error when the bitstream is malformed, a chunk is truncated,
/// or a match refers outside the configured LZXD window.
pub fn decompress(
    input: &[u8],
    output: &mut [u8],
    window_size: WindowSize,
    reference_data: &[u8],
) -> Result<usize> {
    let mut ctx = DecompressCtx::new(input, window_size, reference_data)?;
    ctx.run(output)?;
    Ok(ctx.decoder.out_pos)
}

/// Decompress LZXD data in lenient (forensic) mode.
///
/// Zero-fills the output buffer upfront, then decompresses as far
/// as possible. On errors the damaged region stays zeroed and
/// `had_errors` is set.
///
/// # Errors
///
/// Returns [`Error::OutOfMemory`] without memory for the tables of the decoder.
pub fn decompress_lenient(
    input: &[u8],
    output: &mut [u8],
    window_size: WindowSize,
    reference_data: &[u8],
) -> Result<LenientResult> {
    output.fill(0);
    let mut ctx = DecompressCtx::new(input, window_size, reference_data)?;
    let had_errors = match ctx.run(output) {
        Ok(()) => false,
        Err(Error::OutOfMemory) => return Err(Error::OutOfMemory),
        Err(_) => true,
    };
    Ok(LenientResult {
        bytes_written: ctx.decoder.out_pos,
        had_errors,
    })
}

struct Lzxd<'a> {
    /// Reference data for delta decompression.
    reference_data: &'a [u8],
}

impl Variant for Lzxd<'_> {
    const INVALID_BLOCK_TYPE: &'static str = "LZXD invalid block type";

    fn extend_length(reader: &mut BitReader<'_>, length: usize) -> Result<usize> {
        if length < 257 {
            return Ok(length);
        }
        Ok(length + decode_extra_length(reader)?)
    }

    /// Copy a match, handling offsets that reach into reference data.
    fn copy_match(
        &self,
        output: &mut [u8],
        out_pos: usize,
        offset: usize,
        length: usize,
        _input_pos: usize,
    ) -> Result<()> {
        if offset == 0 {
            return Err(err_invalid_data(0, "LZXD zero match offset"));
        }
        if offset <= out_pos {
            copy_within_output(output, out_pos, offset, length);
            return Ok(());
        }

        // Match reaches into reference data. The conceptual window
        // is [reference_data ++ output], so bytes beyond out_pos
        // are sourced from the end of reference_data.
        let ref_reach = offset - out_pos;
        let Some(ref_start) = self.reference_data.len().checked_sub(ref_reach) else {
            return Err(err_invalid_data(
                0,
                "LZXD match offset exceeds reference data + output",
            ));
        };
        let from_ref = ref_reach.min(length);
        output[out_pos..out_pos + from_ref]
            .copy_from_slice(&self.reference_data[ref_start..ref_start + from_ref]);

        // After exhausting the reference portion, the next bytes
        // in the conceptual window are output[0..], since reference
        // data is logically prepended to the output.
        for i in 0..length - from_ref {
            output[out_pos + from_ref + i] = output[i];
        }
        Ok(())
    }
}

/// Decode the LZXD extra length field (for match lengths >= 257).
///
/// Returns the `extra_len` value; caller adds 257 for total match length.
/// Prefix-coded: 0 → 8 bits (0..255), 10 → 10 bits + 256 (256..1279),
/// 110 → 12 bits + 1280 (1280..5375), 111 → 15 bits (0..32767).
fn decode_extra_length(reader: &mut BitReader<'_>) -> Result<usize> {
    let bit0 = reader.read_bits(1)?;
    if bit0 == 0 {
        return Ok(reader.read_bits(8)? as usize);
    }
    let bit1 = reader.read_bits(1)?;
    if bit1 == 0 {
        return Ok(reader.read_bits(10)? as usize + 256);
    }
    let bit2 = reader.read_bits(1)?;
    if bit2 == 0 {
        return Ok(reader.read_bits(12)? as usize + 256 + 1024);
    }
    Ok(reader.read_bits(15)? as usize)
}

struct DecompressCtx<'a> {
    /// Raw input bytes (full stream).
    input: &'a [u8],
    /// Current byte position in the input stream.
    input_pos: usize,
    decoder: BlockDecoder<Lzxd<'a>>,
}

impl<'a> DecompressCtx<'a> {
    fn new(input: &'a [u8], window_size: WindowSize, reference_data: &'a [u8]) -> Result<Self> {
        Ok(Self {
            input,
            input_pos: 0,
            decoder: BlockDecoder::new(Lzxd { reference_data }, window_size.position_slots())?,
        })
    }

    /// Run decompression across all chunks.
    fn run(&mut self, output: &mut [u8]) -> Result<()> {
        let result = self.decode_chunks(output);
        self.decoder.undo_e8(output);
        result
    }

    fn decode_chunks(&mut self, output: &mut [u8]) -> Result<()> {
        while self.decoder.out_pos < output.len() {
            self.decompress_chunk(output)?;
        }
        Ok(())
    }

    /// Decompress one chunk (up to 32 KB of output).
    fn decompress_chunk(&mut self, output: &mut [u8]) -> Result<()> {
        // Read 16-bit LE chunk-size prefix.
        let rest = &self.input[self.input_pos..];
        let Some((prefix, rest)) = rest.split_first_chunk() else {
            return Err(err_input_truncated(self.input_pos, 2, 0));
        };
        let chunk_size = usize::from(u16::from_le_bytes(*prefix));
        let chunk_start = self.input_pos + prefix.len();
        let Some(chunk) = rest.get(..chunk_size) else {
            return Err(err_input_truncated(chunk_start, chunk_size, rest.len()));
        };
        let mut reader = BitReader::new(chunk);
        reader.set_zero_fill(true);

        // The first chunk starts with the stream header.
        if self.input_pos == 0 {
            self.decoder.read_header(&mut reader)?;
        }

        let out_limit = (self.decoder.out_pos + CHUNK_SIZE).min(output.len());
        while self.decoder.out_pos < out_limit {
            self.decoder.decode_block(&mut reader, output, out_limit)?;
        }

        self.input_pos = chunk_start + chunk_size;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
