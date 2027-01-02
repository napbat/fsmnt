//! Btrfs extent decompression with reusable output storage.

use alloc::boxed::Box;
use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_box_with};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress as inflate, inflate_flags};

use super::resize_zeroed;
use crate::item::Compression;
use crate::{BtrfsError, DecompressionFault, Result};

#[cfg(feature = "zstd")]
mod zstd;

/// Memory of the decoders that one extent after the other can use.
#[derive(Default)]
pub(crate) struct DecodeScratch {
    /// The state has about 10 KiB, which is too much for the stack of a driver.
    zlib: Option<Box<DecompressorOxide>>,
    lzo: Vec<u8>,
    #[cfg(feature = "zstd")]
    zstd: Vec<u8>,
}

impl core::fmt::Debug for DecodeScratch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecodeScratch").finish_non_exhaustive()
    }
}

/// Why a decoder stops. The caller adds which extent it is.
enum Failure {
    Memory,
    Encoded(DecompressionFault),
}

impl From<DecompressionFault> for Failure {
    fn from(fault: DecompressionFault) -> Self {
        Self::Encoded(fault)
    }
}

impl From<TryReserveError> for Failure {
    fn from(_: TryReserveError) -> Self {
        Self::Memory
    }
}

impl From<OutOfMemory> for Failure {
    fn from(_: OutOfMemory) -> Self {
        Self::Memory
    }
}

/// Decompress one extent into a newly allocated buffer.
#[cfg(feature = "fuzzing")]
pub(crate) fn decompress(
    data: &[u8],
    compression: Compression,
    output_length: u64,
    sector_size: u32,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    decompress_into(
        0,
        data,
        compression,
        output_length,
        sector_size,
        &mut DecodeScratch::default(),
        &mut output,
    )?;
    Ok(output)
}

/// Decompress the extent at `logical` while retaining `output`'s allocation.
pub(crate) fn decompress_into(
    logical: u64,
    data: &[u8],
    compression: Compression,
    output_length: u64,
    sector_size: u32,
    scratch: &mut DecodeScratch,
    output: &mut Vec<u8>,
) -> Result<()> {
    let output_length = usize::try_from(output_length).map_err(|_| BtrfsError::IntegerOverflow)?;
    let sector_size = usize::try_from(sector_size).map_err(|_| BtrfsError::IntegerOverflow)?;
    let decoded = match compression {
        Compression::None => {
            replace_from_slice(output, data).map(|()| data.len().min(output_length))
        }
        Compression::Zlib => decompress_zlib(data, output_length, &mut scratch.zlib, output),
        #[cfg(feature = "zstd")]
        Compression::Zstd => zstd::decompress(data, output_length, &mut scratch.zstd, output),
        #[cfg(not(feature = "zstd"))]
        Compression::Zstd => return Err(BtrfsError::ZstdDisabled),
        Compression::Lzo => {
            decompress_lzo(data, output_length, sector_size, &mut scratch.lzo, output)
        }
    };
    let decoded =
        decoded.and_then(|length| fill_last_sector(length, output_length, sector_size, output));
    decoded.map_err(|failure| match failure {
        Failure::Memory => BtrfsError::OutOfMemory,
        Failure::Encoded(fault) => BtrfsError::DecompressionFailed {
            compression: compression.raw(),
            logical,
            fault,
        },
    })
}

#[inline(never)]
fn decompress_zlib(
    data: &[u8],
    output_length: usize,
    state: &mut Option<Box<DecompressorOxide>>,
    output: &mut Vec<u8>,
) -> Result<usize, Failure> {
    resize_output(output, output_length)?;
    let decoder = match state {
        Some(decoder) => decoder,
        None => state.insert(try_box_with(DecompressorOxide::new)?),
    };
    decoder.init();
    let (status, _, decoded_length) = inflate(
        decoder,
        data,
        output,
        0,
        inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    match status {
        // The stream of an inline extent can hold more than `ram_bytes`.
        TINFLStatus::Done | TINFLStatus::HasMoreOutput => Ok(decoded_length),
        TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress => {
            Err(DecompressionFault::Truncated.into())
        }
        TINFLStatus::Adler32Mismatch => Err(DecompressionFault::Checksum.into()),
        TINFLStatus::BadParam | TINFLStatus::Failed => Err(DecompressionFault::Malformed.into()),
    }
}

/// Decodes the LZO container of Btrfs: the total length, and then a segment with
/// its length for each sector. No length crosses the end of a sector.
#[inline(never)]
fn decompress_lzo(
    data: &[u8],
    output_length: usize,
    sector_size: usize,
    decoded: &mut Vec<u8>,
    output: &mut Vec<u8>,
) -> Result<usize, Failure> {
    const LENGTH_SIZE: usize = 4;
    if sector_size < LENGTH_SIZE {
        return Err(DecompressionFault::Malformed.into());
    }
    let total_length = lzo_length(data, 0)?;
    let data = data
        .get(..total_length)
        .ok_or(DecompressionFault::Truncated)?;

    output.clear();
    output.try_reserve_exact(output_length)?;
    resize_output(decoded, sector_size)?;
    let mut position = LENGTH_SIZE;
    while position < total_length && output.len() < output_length {
        let sector_remaining = sector_size - (position % sector_size);
        if sector_remaining < LENGTH_SIZE {
            if total_length - position <= sector_remaining {
                break;
            }
            position += sector_remaining;
        }
        let segment_length = lzo_length(data, position)?;
        position += LENGTH_SIZE;
        let segment = data[position..]
            .get(..segment_length)
            .ok_or(DecompressionFault::Truncated)?;
        let decoded_length = lzokay::decompress::decompress(segment, decoded)
            .map_err(|_| DecompressionFault::Malformed)?;
        let required = output_length - output.len();
        output.extend_from_slice(&decoded[..decoded_length.min(required)]);
        position += segment_length;
    }
    Ok(output.len())
}

fn lzo_length(data: &[u8], position: usize) -> Result<usize, DecompressionFault> {
    let bytes = data
        .get(position..)
        .and_then(|data| data.first_chunk())
        .ok_or(DecompressionFault::Truncated)?;
    usize::try_from(u32::from_le_bytes(*bytes)).map_err(|_| DecompressionFault::Malformed)
}

/// Fills the output with zeros after the content of a stream. Linux compresses a file up
/// to its end, which can be in the last sector of the extent.
fn fill_last_sector(
    actual: usize,
    expected: usize,
    sector_size: usize,
    output: &mut Vec<u8>,
) -> Result<(), Failure> {
    if actual == expected || actual < expected && expected - actual < sector_size {
        output.truncate(actual);
        output.try_reserve_exact(expected - output.len())?;
        output.resize(expected, 0);
        return Ok(());
    }
    Err(DecompressionFault::Length { expected, actual }.into())
}

fn resize_output(output: &mut Vec<u8>, length: usize) -> Result<(), Failure> {
    resize_zeroed(output, length).map_err(|_| Failure::Memory)
}

fn replace_from_slice(output: &mut Vec<u8>, data: &[u8]) -> Result<(), Failure> {
    output.clear();
    output.try_reserve_exact(data.len())?;
    output.extend_from_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests;
