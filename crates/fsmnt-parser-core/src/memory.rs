//! Memory for code that must go on when an allocation fails.
//!
//! In the kernel of an operating system, a failed allocation is a normal event.
//! `Box::new`, `vec![..]` and `push` stop the system then. The functions of this
//! module, and `try_reserve` of the collections, return an error instead.

use alloc::alloc::{Layout, alloc};
use alloc::boxed::Box;
use alloc::collections::TryReserveError;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ptr::NonNull;

use spin::Mutex;

use crate::{ErrorKind, io};

/// The system has no memory for an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfMemory;

impl fmt::Display for OutOfMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("out of memory")
    }
}

impl core::error::Error for OutOfMemory {}

impl From<TryReserveError> for OutOfMemory {
    fn from(_: TryReserveError) -> Self {
        Self
    }
}

impl From<OutOfMemory> for io::Error {
    fn from(error: OutOfMemory) -> Self {
        ErrorKind::Other.with_error(error)
    }
}

/// Moves `value` to the heap.
///
/// # Errors
///
/// Returns an error if the allocation fails. `value` is then dropped.
#[expect(
    unsafe_code,
    reason = "the stable standard library has no fallible Box::new"
)]
pub fn try_box<T>(value: T) -> Result<Box<T>, OutOfMemory> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        // A box of a type without a size does not allocate.
        return Ok(Box::new(value));
    }
    // SAFETY: The size of the layout is not zero.
    let memory = unsafe { alloc(layout) };
    let memory = NonNull::new(memory.cast::<T>()).ok_or(OutOfMemory)?;
    // SAFETY: The memory is new, and its layout is that of `T`.
    unsafe { memory.write(value) };
    // SAFETY: The global allocator gave the memory for the layout of `T`, the
    // memory holds a value, and nothing else owns it.
    Ok(unsafe { Box::from_raw(memory.as_ptr()) })
}

/// Makes a vector of `length` zero bytes.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_zeroed(length: usize) -> Result<Vec<u8>, OutOfMemory> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length)?;
    bytes.resize(length, 0);
    Ok(bytes)
}

/// Copies a slice to a new vector.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_to_vec<T: Copy>(values: &[T]) -> Result<Vec<T>, OutOfMemory> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(values.len())?;
    copy.extend_from_slice(values);
    Ok(copy)
}

/// Copies a text to a new string.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_to_string(text: &str) -> Result<String, OutOfMemory> {
    let mut copy = String::new();
    copy.try_reserve_exact(text.len())?;
    copy.push_str(text);
    Ok(copy)
}

/// Adds a value to the end of a vector.
///
/// # Errors
///
/// Returns an error if the vector cannot grow. It is then as before.
pub fn try_push<T>(values: &mut Vec<T>, value: T) -> Result<(), OutOfMemory> {
    values.try_reserve(1)?;
    values.push(value);
    Ok(())
}

/// The number of values that a [`Spare`] keeps.
const SPARE_SLOTS: usize = 4;

/// Values that requests use again: a buffer, or a cache of decoded blocks.
///
/// A request takes a value, works with it, and puts it back. No other request
/// sees it in between, so no lock is necessary during the work. If there is no
/// spare value, the request makes one.
///
/// No function waits: a slot that another thread uses at this moment counts as
/// empty. A `Spare` is thus safe at each interrupt level at which the drop of a
/// value is safe.
pub struct Spare<T> {
    slots: [Mutex<Option<T>>; SPARE_SLOTS],
}

impl<T> Spare<T> {
    /// Makes an empty store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { Mutex::new(None) }; SPARE_SLOTS],
        }
    }

    /// Takes a value, if there is one.
    pub fn take(&self) -> Option<T> {
        self.slots
            .iter()
            .find_map(|slot| slot.try_lock().and_then(|mut slot| slot.take()))
    }

    /// Keeps a value for a later request, or drops it if the store is full.
    pub fn put(&self, value: T) {
        for slot in &self.slots {
            if let Some(mut slot) = slot.try_lock()
                && slot.is_none()
            {
                *slot = Some(value);
                return;
            }
        }
    }
}

impl<T> Default for Spare<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> fmt::Debug for Spare<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spare").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boxed_value_is_dropped_one_time() {
        let value = alloc::sync::Arc::new(7);
        let boxed = try_box(alloc::sync::Arc::clone(&value)).expect("memory");
        assert_eq!(**boxed, 7);
        drop(boxed);
        assert_eq!(alloc::sync::Arc::strong_count(&value), 1);
        try_box(()).expect("no memory is necessary");
    }

    #[test]
    fn an_impossible_length_is_an_error() {
        assert_eq!(try_zeroed(usize::MAX), Err(OutOfMemory));
    }

    #[test]
    fn a_spare_value_has_one_user() {
        let spare = Spare::new();
        assert_eq!(spare.take(), None);
        for value in 0..=SPARE_SLOTS {
            spare.put(value);
        }
        let mut values: Vec<_> = core::iter::from_fn(|| spare.take()).collect();
        values.sort_unstable();
        assert_eq!(values, [0, 1, 2, 3]);
    }
}
