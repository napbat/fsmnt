//! Key schedules on the heap.

use alloc::boxed::Box;

use aes::cipher::KeyInit;
use aes::cipher::generic_array::GenericArray;
use fsmnt_parser_core::memory::{OutOfMemory, try_box_with};

/// Makes the key schedule of a block cipher.
///
/// The one of AES has 960 bytes, which is too much for the stack of a kernel. The
/// cipher crates clear a schedule when it is dropped.
///
/// # Panics
///
/// Panics if `key` does not have the length of a key of the cipher.
pub(crate) fn schedule<C: KeyInit>(key: &[u8]) -> Result<Box<C>, OutOfMemory> {
    let key = GenericArray::from_slice(key);
    try_box_with(|| C::new(key))
}
