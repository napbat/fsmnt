//! Shared FFI bindings for wimlib compression APIs via dynamic loading.
//!
//! Used by both `tests/wimlib_cross.rs` and `benches/wimlib_compare.rs`.
//! Loads wimlib at runtime; tests/benches skip gracefully when unavailable.

use std::ffi::c_void;
use std::fmt;
use std::sync::Arc;

#[repr(i32)]
#[derive(Clone, Copy, Debug)]
/// Compression formats supported by the wimlib comparison helpers.
pub enum WimlibCompressionType {
    /// XPRESS Huffman compression.
    Xpress = 1,
    /// LZX compression.
    Lzx = 2,
}

#[derive(Debug)]
/// Error status returned by a wimlib operation.
pub struct WimlibError {
    /// Native wimlib error code.
    pub code: i32,
}

impl fmt::Display for WimlibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wimlib error code {}", self.code)
    }
}

type CreateCompressorFn = unsafe extern "C" fn(
    ctype: i32,
    max_block_size: usize,
    compression_level: u32,
    compressor_ret: *mut *mut c_void,
) -> i32;

type CompressFn = unsafe extern "C" fn(
    uncompressed_data: *const u8,
    uncompressed_size: usize,
    compressed_data: *mut u8,
    compressed_size_avail: usize,
    compressor: *mut c_void,
) -> usize;

type FreeCompressorFn = unsafe extern "C" fn(compressor: *mut c_void);

type CreateDecompressorFn = unsafe extern "C" fn(
    ctype: i32,
    max_block_size: usize,
    decompressor_ret: *mut *mut c_void,
) -> i32;

type DecompressFn = unsafe extern "C" fn(
    compressed_data: *const u8,
    compressed_size: usize,
    uncompressed_data: *mut u8,
    uncompressed_size: usize,
    decompressor: *mut c_void,
) -> i32;

type FreeDecompressorFn = unsafe extern "C" fn(decompressor: *mut c_void);

/// Dynamically loaded wimlib API.
///
/// The function pointers stay valid because the struct also owns the
/// library that they point into.
#[derive(Debug)]
pub struct Wimlib {
    _library: libloading::Library,
    create_compressor: CreateCompressorFn,
    compress: CompressFn,
    free_compressor: FreeCompressorFn,
    create_decompressor: CreateDecompressorFn,
    decompress: DecompressFn,
    free_decompressor: FreeDecompressorFn,
}

fn library_candidates() -> &'static [&'static str] {
    if cfg!(target_os = "linux") {
        &[
            "libwim.so",
            "libwim.so.15",
            "libwimlib.so",
            "libwimlib.so.15",
        ]
    } else if cfg!(target_os = "macos") {
        &["libwim.dylib", "libwim.15.dylib", "libwimlib.dylib"]
    } else if cfg!(target_os = "windows") {
        &["libwim-15.dll", "libwim.dll", "wimlib.dll"]
    } else {
        &[]
    }
}

impl Wimlib {
    /// Load the first available platform-specific wimlib shared library.
    #[must_use]
    #[expect(
        unsafe_code,
        reason = "loading a shared library and resolving its symbols are unchecked operations"
    )]
    pub fn load() -> Option<Arc<Self>> {
        let library = library_candidates().iter().find_map(|name| {
            // SAFETY: each candidate is a file name of wimlib. The load runs
            // only the C runtime initializers of that library, and they have
            // no preconditions.
            unsafe { libloading::Library::new(*name).ok() }
        })?;

        // SAFETY: each symbol is looked up by its wimlib name, and the
        // matching function type repeats the declaration in `wimlib.h`. The
        // pointers are copied out of the library borrow, but the returned
        // struct owns the library, so it stays loaded while they exist.
        unsafe {
            let create_compressor = *library
                .get::<CreateCompressorFn>(b"wimlib_create_compressor")
                .ok()?;
            let compress = *library.get::<CompressFn>(b"wimlib_compress").ok()?;
            let free_compressor = *library
                .get::<FreeCompressorFn>(b"wimlib_free_compressor")
                .ok()?;
            let create_decompressor = *library
                .get::<CreateDecompressorFn>(b"wimlib_create_decompressor")
                .ok()?;
            let decompress = *library.get::<DecompressFn>(b"wimlib_decompress").ok()?;
            let free_decompressor = *library
                .get::<FreeDecompressorFn>(b"wimlib_free_decompressor")
                .ok()?;

            Some(Arc::new(Self {
                _library: library,
                create_compressor,
                compress,
                free_compressor,
                create_decompressor,
                decompress,
                free_decompressor,
            }))
        }
    }
}

/// Owned wimlib compressor handle.
///
/// The raw pointer makes the type neither `Send` nor `Sync`, so one thread
/// owns the handle and the calls on it cannot overlap.
#[derive(Debug)]
pub struct WimlibCompressor {
    wimlib: Arc<Wimlib>,
    handle: *mut c_void,
}

impl WimlibCompressor {
    /// Create a compressor for `ctype` and the requested maximum block size.
    ///
    /// # Errors
    ///
    /// Returns the native wimlib error when the compressor cannot be created.
    #[expect(
        unsafe_code,
        reason = "the constructor calls wimlib through a function pointer"
    )]
    pub fn new(
        wimlib: &Arc<Wimlib>,
        ctype: WimlibCompressionType,
        max_block_size: usize,
    ) -> Result<Self, WimlibError> {
        let mut handle: *mut c_void = std::ptr::null_mut();
        // SAFETY: `wimlib` keeps the library loaded. `ctype` is a valid
        // `wimlib_compression_type`, and the function writes one pointer
        // through `handle`, which is a live local.
        let ret =
            unsafe { (wimlib.create_compressor)(ctype as i32, max_block_size, 0, &raw mut handle) };
        if ret != 0 {
            return Err(WimlibError { code: ret });
        }
        Ok(Self {
            wimlib: Arc::clone(wimlib),
            handle,
        })
    }

    /// Compress `src` into `dst`, returning the number of bytes written.
    #[expect(
        unsafe_code,
        reason = "the compressor calls wimlib through a function pointer"
    )]
    pub fn compress(&self, src: &[u8], dst: &mut [u8]) -> usize {
        // SAFETY: each buffer pointer is passed with the length of its
        // slice, and `dst` is exclusively borrowed. `new` created the handle
        // and only `drop` frees it. This type is not `Sync`, so no other
        // call uses the handle now. wimlib returns 0 for a `src` that
        // exceeds the block size of the handle.
        unsafe {
            (self.wimlib.compress)(
                src.as_ptr(),
                src.len(),
                dst.as_mut_ptr(),
                dst.len(),
                self.handle,
            )
        }
    }
}

impl Drop for WimlibCompressor {
    #[expect(
        unsafe_code,
        reason = "the destructor calls wimlib through a function pointer"
    )]
    fn drop(&mut self) {
        // SAFETY: `new` created the handle, and nothing can use it after
        // this drop. The `wimlib` field drops later, so the library is
        // still loaded.
        unsafe {
            (self.wimlib.free_compressor)(self.handle);
        }
    }
}

/// Owned wimlib decompressor handle.
///
/// The raw pointer makes the type neither `Send` nor `Sync`, so one thread
/// owns the handle and the calls on it cannot overlap.
#[derive(Debug)]
pub struct WimlibDecompressor {
    wimlib: Arc<Wimlib>,
    handle: *mut c_void,
}

impl WimlibDecompressor {
    /// Create a decompressor for `ctype` and the requested maximum block size.
    ///
    /// # Errors
    ///
    /// Returns the native wimlib error when the decompressor cannot be created.
    #[expect(
        unsafe_code,
        reason = "the constructor calls wimlib through a function pointer"
    )]
    pub fn new(
        wimlib: &Arc<Wimlib>,
        ctype: WimlibCompressionType,
        max_block_size: usize,
    ) -> Result<Self, WimlibError> {
        let mut handle: *mut c_void = std::ptr::null_mut();
        // SAFETY: `wimlib` keeps the library loaded. `ctype` is a valid
        // `wimlib_compression_type`, and the function writes one pointer
        // through `handle`, which is a live local.
        let ret =
            unsafe { (wimlib.create_decompressor)(ctype as i32, max_block_size, &raw mut handle) };
        if ret != 0 {
            return Err(WimlibError { code: ret });
        }
        Ok(Self {
            wimlib: Arc::clone(wimlib),
            handle,
        })
    }

    /// Decompress `src` into `dst`.
    ///
    /// # Errors
    ///
    /// Returns the native wimlib error when the stream cannot be decoded.
    #[expect(
        unsafe_code,
        reason = "the decompressor calls wimlib through a function pointer"
    )]
    pub fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, WimlibError> {
        // SAFETY: each buffer pointer is passed with the length of its
        // slice, and `dst` is exclusively borrowed. `new` created the handle
        // and only `drop` frees it. This type is not `Sync`, so no other
        // call uses the handle now. wimlib returns an error for a `dst`
        // that exceeds the block size of the handle.
        let ret = unsafe {
            (self.wimlib.decompress)(
                src.as_ptr(),
                src.len(),
                dst.as_mut_ptr(),
                dst.len(),
                self.handle,
            )
        };
        if ret != 0 {
            return Err(WimlibError { code: ret });
        }
        Ok(dst.len())
    }
}

impl Drop for WimlibDecompressor {
    #[expect(
        unsafe_code,
        reason = "the destructor calls wimlib through a function pointer"
    )]
    fn drop(&mut self) {
        // SAFETY: `new` created the handle, and nothing can use it after
        // this drop. The `wimlib` field drops later, so the library is
        // still loaded.
        unsafe {
            (self.wimlib.free_decompressor)(self.handle);
        }
    }
}
