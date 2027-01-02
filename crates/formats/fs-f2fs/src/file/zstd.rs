//! One zstd frame, decoded in memory of the caller.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_resize;
use structured_zstd::decoding::workspace::{
    DecodeLimits, MalformedInput, WorkBudget, WorkspaceConfigError, WorkspaceDecodeError,
    WorkspaceDecoder, workspace_bytes,
};

use super::cluster::Failure;
use crate::DecompressionFault;

/// Decodes the frame `data`, and returns the number of bytes in `output`.
///
/// `workspace` is the memory of the decoder. It grows for the size of a cluster, and
/// its content has no meaning between two calls.
pub(super) fn decompress(
    data: &[u8],
    workspace: &mut Vec<u8>,
    output: &mut [u8],
) -> Result<usize, Failure> {
    // Linux uses a window of the size of a cluster.
    let window = output.len() as u64;
    // A cluster has a fixed upper limit, so only a tiny address space fails.
    let configured = |_: WorkspaceConfigError| Failure::Memory;
    let needed = workspace_bytes(window).map_err(configured)?;
    if workspace.len() < needed {
        try_resize(workspace, needed).map_err(|_| Failure::Memory)?;
    }
    let mut decoder =
        WorkspaceDecoder::new(workspace, DecodeLimits::new(window)).map_err(configured)?;
    // The length of the frame already limits the work.
    let mut work = WorkBudget::new(u64::MAX);
    match decoder.step(data, true, output, &mut work) {
        Ok(progress) => Ok(progress.produced),
        Err(WorkspaceDecodeError::Truncated) => Err(DecompressionFault::Truncated.into()),
        Err(WorkspaceDecodeError::Malformed(MalformedInput::Checksum { .. })) => {
            Err(DecompressionFault::Checksum.into())
        }
        Err(_) => Err(DecompressionFault::Malformed.into()),
    }
}
