//! Error types for nt-compression.

use fsmnt_parser_core::memory::OutOfMemory;
use thiserror::Error;

/// Central result type for nt-compression.
pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Compression/decompression error.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The compressed input ended before a required field or payload.
    #[error(
        "input truncated at offset {offset:#x}: \
         expected at least {expected} bytes, got {actual}"
    )]
    InputTruncated {
        /// Byte offset where the truncated read began.
        offset: usize,
        /// Minimum number of bytes required at that location.
        expected: usize,
        /// Number of bytes actually available.
        actual: usize,
    },

    /// The caller-provided output buffer cannot hold the result.
    #[error(
        "output buffer too small: need {expected} bytes, \
         have {actual}"
    )]
    OutputTooSmall {
        /// Required output capacity in bytes.
        expected: usize,
        /// Available output capacity in bytes.
        actual: usize,
    },

    /// The stream contains an invalid field or encoding.
    #[error("invalid data at offset {offset:#x}: {reason}")]
    InvalidData {
        /// Byte offset associated with the invalid data.
        offset: usize,
        /// Human-readable explanation of the violated invariant.
        reason: &'static str,
    },

    /// Canonical code lengths cannot form a valid Huffman table.
    #[error("invalid Huffman table: {reason}")]
    InvalidHuffmanTable {
        /// Static explanation of the table defect.
        reason: &'static str,
    },

    /// The system has no memory for the tables of the decoder.
    #[error("out of memory")]
    OutOfMemory,
}

impl From<OutOfMemory> for Error {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// Makes a zeroed `T` on the heap, without a copy of it on the stack.
#[cfg(any(
    feature = "xpress-huffman",
    feature = "lzx",
    feature = "lzxd",
    feature = "lzx-cab",
    feature = "compress-lznt1"
))]
pub(crate) fn zeroed_box<T: zerocopy::FromZeros>() -> Result<alloc::boxed::Box<T>> {
    T::new_box_zeroed().map_err(|_| Error::OutOfMemory)
}

/// Result of lenient (forensic) decompression.
#[derive(Clone, Debug)]
pub struct LenientResult {
    /// Bytes written to the output buffer
    /// (including zero-filled regions).
    pub bytes_written: usize,
    /// Whether any decompression errors or truncation occurred.
    pub had_errors: bool,
}

#[cfg(any(feature = "lzx", feature = "lzxd", feature = "lzx-cab"))]
#[cold]
#[inline(never)]
pub(crate) fn err_invalid_data(offset: usize, reason: &'static str) -> Error {
    Error::InvalidData { offset, reason }
}

#[cfg(any(feature = "lzx", feature = "lzxd", feature = "lzx-cab"))]
#[cold]
#[inline(never)]
pub(crate) fn err_output_too_small(expected: usize, actual: usize) -> Error {
    Error::OutputTooSmall { expected, actual }
}

#[cfg(any(
    feature = "xpress-huffman",
    feature = "lzx",
    feature = "lzxd",
    feature = "lzx-cab"
))]
#[cold]
#[inline(never)]
pub(crate) fn err_input_truncated(offset: usize, expected: usize, actual: usize) -> Error {
    Error::InputTruncated {
        offset,
        expected,
        actual,
    }
}
