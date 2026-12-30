//! Shared FFI bindings for Windows RTL compression APIs (`ntdll.dll`).
//!
//! Used by both `tests/windows_rtl.rs` and `benches/rtl_compare.rs`.
#![cfg(target_os = "windows")]

/// Windows native status code returned by RTL compression routines.
type NtStatus = i32;

/// Check whether an NTSTATUS code indicates success (severity = 0).
fn nt_success(status: NtStatus) -> bool {
    status >= 0
}

/// Native LZNT1 compression format identifier.
#[cfg(feature = "compress-lznt1")]
pub const COMPRESSION_FORMAT_LZNT1: u16 = 2;
/// Native XPRESS compression format identifier.
#[cfg(feature = "compress-xpress")]
pub const COMPRESSION_FORMAT_XPRESS: u16 = 3;
/// Native XPRESS Huffman compression format identifier.
#[cfg(feature = "compress-xpress-huffman")]
pub const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 4;

/// Native maximum-compression engine selector.
const COMPRESSION_ENGINE_MAXIMUM: u16 = 0x0100;

#[expect(
    unsafe_code,
    reason = "ntdll.dll is a C library, so its functions need an extern block"
)]
#[link(name = "ntdll")]
unsafe extern "system" {
    /// Query workspace sizes for an RTL compression format.
    fn RtlGetCompressionWorkSpaceSize(
        format: u16,
        workspace_buf_size: *mut u32,
        fragment_workspace_size: *mut u32,
    ) -> NtStatus;

    /// Compress a buffer with an RTL compression format.
    fn RtlCompressBuffer(
        format: u16,
        uncompressed: *const u8,
        uncompressed_len: u32,
        compressed: *mut u8,
        compressed_buf_len: u32,
        uncompressed_chunk_size: u32,
        final_compressed_size: *mut u32,
        workspace: *mut u8,
    ) -> NtStatus;

    /// Decompress a buffer with an RTL compression format and workspace.
    fn RtlDecompressBufferEx(
        format: u16,
        uncompressed: *mut u8,
        uncompressed_buf_len: u32,
        compressed: *const u8,
        compressed_len: u32,
        final_uncompressed_size: *mut u32,
        workspace: *mut u8,
    ) -> NtStatus;
}

/// An RTL compression format with a workspace of the size it needs.
#[derive(Debug)]
pub struct RtlCodec {
    format: u16,
    /// At least as large as both sizes that Windows reports for `format`.
    /// The element type gives the allocation the alignment of a heap block.
    workspace: Vec<u128>,
}

impl RtlCodec {
    /// Allocate the workspace for the given RTL format.
    ///
    /// # Panics
    ///
    /// Panics if Windows rejects the format or cannot report its workspace
    /// sizes.
    #[must_use]
    #[expect(unsafe_code, reason = "the workspace query is an ntdll.dll call")]
    pub fn new(format: u16) -> Self {
        let mut compress_size: u32 = 0;
        let mut fragment_size: u32 = 0;
        // SAFETY: both pointers come from live, exclusively borrowed `u32`
        // locals. The function writes one `u32` through each of them.
        let status = unsafe {
            RtlGetCompressionWorkSpaceSize(
                format | COMPRESSION_ENGINE_MAXIMUM,
                &raw mut compress_size,
                &raw mut fragment_size,
            )
        };
        assert!(
            nt_success(status),
            "RtlGetCompressionWorkSpaceSize failed: 0x{status:08X}"
        );
        // The documentation does not say which of the two sizes applies to
        // `RtlDecompressBufferEx`, so take the larger one.
        let bytes = compress_size.max(fragment_size) as usize;
        Self {
            format,
            workspace: vec![0; bytes.div_ceil(size_of::<u128>())],
        }
    }

    /// Compress `input` using the RTL API with maximum compression.
    ///
    /// # Panics
    ///
    /// Panics if the native compressor rejects the input or output allocation.
    #[expect(unsafe_code, reason = "the native compressor is an ntdll.dll call")]
    pub fn compress(&mut self, input: &[u8]) -> Vec<u8> {
        let mut compressed = vec![0u8; input.len() * 2 + 4096];
        let mut final_size: u32 = 0;
        // SAFETY: each buffer pointer is passed with the length of its slice,
        // and the output buffer is exclusively borrowed. `new` sized the
        // workspace for this format and engine, and the call holds it
        // exclusively. `final_size` is a live local.
        let status = unsafe {
            RtlCompressBuffer(
                self.format | COMPRESSION_ENGINE_MAXIMUM,
                input.as_ptr(),
                u32::try_from(input.len()).expect("the RTL API accepts buffers smaller than 4 GiB"),
                compressed.as_mut_ptr(),
                u32::try_from(compressed.len())
                    .expect("the RTL API accepts buffers smaller than 4 GiB"),
                4096,
                &raw mut final_size,
                self.workspace.as_mut_ptr().cast(),
            )
        };
        assert!(
            nt_success(status),
            "RtlCompressBuffer failed: 0x{status:08X}"
        );
        compressed.truncate(final_size as usize);
        compressed
    }

    /// Decompress RTL-compressed data into `output`.
    ///
    /// Returns the number of bytes written.
    ///
    /// # Panics
    ///
    /// Panics if the native decompressor rejects the stream or output size.
    #[expect(unsafe_code, reason = "the native decompressor is an ntdll.dll call")]
    pub fn decompress(&mut self, compressed: &[u8], output: &mut [u8]) -> usize {
        let mut final_size: u32 = 0;
        // SAFETY: each buffer pointer is passed with the length of its slice,
        // and `output` is exclusively borrowed. The workspace is at least as
        // large as each size that Windows reports for this format, and the
        // call holds it exclusively. `final_size` is a live local.
        let status = unsafe {
            RtlDecompressBufferEx(
                self.format,
                output.as_mut_ptr(),
                u32::try_from(output.len())
                    .expect("the RTL API accepts buffers smaller than 4 GiB"),
                compressed.as_ptr(),
                u32::try_from(compressed.len())
                    .expect("the RTL API accepts buffers smaller than 4 GiB"),
                &raw mut final_size,
                self.workspace.as_mut_ptr().cast(),
            )
        };
        assert!(
            nt_success(status),
            "RtlDecompressBufferEx failed: 0x{status:08X}"
        );
        final_size as usize
    }
}
