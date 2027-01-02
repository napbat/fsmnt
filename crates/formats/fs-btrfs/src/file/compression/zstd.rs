//! The first zstd frame of an extent, decoded without a heap allocation.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_box;
use structured_zstd::decoding::workspace::{
    DecodeLimits, LimitExceeded, MalformedInput, WorkBudget, WorkspaceConfigError,
    WorkspaceDecodeError, WorkspaceDecoder, workspace_bytes,
};

use super::{Failure, check_decoded_length, resize_output};
use crate::DecompressionFault;

/// The largest window that Btrfs writes, `ZSTD_BTRFS_MAX_WINDOWLOG`.
const BTRFS_WINDOW: u64 = 128 * 1024;

/// The largest window that this decoder accepts.
///
/// RFC 8878 recommends 8 MiB. The limit bounds the memory that a hostile frame
/// can claim.
const MAX_WINDOW: u64 = 8 * 1024 * 1024;

const MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Decodes the first frame of `data` into `output`.
///
/// `workspace` is the memory of the decoder. It grows for the window of the
/// frame, and its content has no meaning between two calls.
pub(super) fn decompress(
    data: &[u8],
    output_length: usize,
    workspace: &mut Vec<u8>,
    output: &mut Vec<u8>,
) -> Result<(), Failure> {
    resize_output(output, output_length)?;
    let frame = first_frame(data);
    let decoded_length = match decode_frame(frame, BTRFS_WINDOW, workspace, output) {
        Err(Failure::Encoded(DecompressionFault::Window { requested }))
            if requested <= MAX_WINDOW =>
        {
            decode_frame(frame, requested, workspace, output)?
        }
        decoded => decoded?,
    };
    check_decoded_length(decoded_length, output_length)
}

/// Decodes `frame` until its end or until `output` is full.
fn decode_frame(
    frame: &[u8],
    max_window: u64,
    workspace: &mut Vec<u8>,
    output: &mut [u8],
) -> Result<usize, Failure> {
    // The window has a fixed upper limit, so only a tiny address space fails.
    let needed = workspace_bytes(max_window).map_err(|_| Failure::Memory)?;
    if workspace.len() < needed {
        resize_output(workspace, needed)?;
    }
    let mut decoder = boxed_decoder(workspace, max_window)?;
    // The length of the frame already limits the work: a block has at least
    // three bytes of input and at most 128 KiB of output.
    let mut work = WorkBudget::new(u64::MAX);
    match decoder.step(frame, true, output, &mut work) {
        Ok(progress) => Ok(progress.produced),
        Err(error) => Err(fault_of(&error).into()),
    }
}

/// Makes the decoder, which has too many fields for the stack of the decoding.
#[inline(never)]
fn boxed_decoder(
    workspace: &mut [u8],
    max_window: u64,
) -> Result<Box<WorkspaceDecoder<'_>>, Failure> {
    let decoder = WorkspaceDecoder::new(workspace, DecodeLimits::new(max_window))
        .map_err(|_: WorkspaceConfigError| Failure::Memory)?;
    Ok(try_box(decoder)?)
}

const fn fault_of(error: &WorkspaceDecodeError) -> DecompressionFault {
    match error {
        WorkspaceDecodeError::Truncated => DecompressionFault::Truncated,
        WorkspaceDecodeError::Malformed(MalformedInput::Checksum { .. }) => {
            DecompressionFault::Checksum
        }
        WorkspaceDecodeError::Limit(LimitExceeded::Window { requested, .. }) => {
            DecompressionFault::Window {
                requested: *requested,
            }
        }
        _ => DecompressionFault::Malformed,
    }
}

/// Cuts off what follows the first frame of `data`.
///
/// The kernel ends decoding at the first frame and ignores the sector padding
/// that fills `disk_num_bytes`. The decoder would take that padding for another
/// frame header. If `data` does not hold a complete frame, this function
/// returns all of it, and the decoder reports the fault.
fn first_frame(data: &[u8]) -> &[u8] {
    frame_length(data)
        .and_then(|length| data.get(..length))
        .unwrap_or(data)
}

/// Adds up the sizes in the frame header and in the block headers (RFC 8878,
/// section 3.1.1).
fn frame_length(data: &[u8]) -> Option<usize> {
    if !data.starts_with(&MAGIC) {
        return None;
    }
    let descriptor = *data.get(MAGIC.len())?;
    let single_segment = descriptor & 0x20 != 0;
    let dictionary_id = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let content_size = [usize::from(single_segment), 2, 4, 8][usize::from(descriptor >> 6)];
    let checksum = if descriptor & 0x04 != 0 { 4 } else { 0 };
    let window = usize::from(!single_segment);

    let mut position = MAGIC.len() + 1 + window + dictionary_id + content_size;
    loop {
        let &[low, middle, high] = data.get(position..)?.first_chunk::<3>()?;
        let header = usize::from(low) | usize::from(middle) << 8 | usize::from(high) << 16;
        // An RLE block has one byte of content, whatever size it states.
        let content = if header >> 1 & 3 == 1 { 1 } else { header >> 3 };
        // Cannot overflow: the position is in the data, and a header has 24 bits.
        position += 3 + content;
        if header & 1 != 0 {
            return Some(position + checksum);
        }
    }
}
