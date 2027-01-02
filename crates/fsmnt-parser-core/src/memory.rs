//! Memory for code that must go on when an allocation fails.
//!
//! In the kernel of an operating system, a failed allocation is a normal event.
//! `Box::new`, `vec![..]` and `push` stop the system then. The functions of this
//! module, and `try_reserve` of the collections, return an error instead.

mod map;
mod sort;

pub use map::TryMap;
pub use sort::{sort_by, sort_by_key};

use alloc::alloc::{Layout, alloc};
use alloc::boxed::Box;
use alloc::collections::TryReserveError;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Deref;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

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
    /// The result has no cause, because that would need an allocation.
    fn from(_: OutOfMemory) -> Self {
        ErrorKind::OutOfMemory.into()
    }
}

/// Moves `value` to the heap.
///
/// # Errors
///
/// Returns an error if the allocation fails. `value` is then dropped.
pub fn try_box<T>(value: T) -> Result<Box<T>, OutOfMemory> {
    try_box_with(|| value)
}

/// Makes a value on the heap.
///
/// It gets the memory first, and `make` runs only then. So an optimized build can
/// write a large value, such as the key schedule of a cipher, directly to its
/// place, and the value does not need the stack.
///
/// # Errors
///
/// Returns an error if the allocation fails. `make` does not run then.
#[expect(
    unsafe_code,
    reason = "the stable standard library has no fallible Box::new"
)]
#[inline]
pub fn try_box_with<T>(make: impl FnOnce() -> T) -> Result<Box<T>, OutOfMemory> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        // A box of a type without a size does not allocate.
        return Ok(Box::new(make()));
    }
    // SAFETY: The size of the layout is not zero.
    let memory = unsafe { alloc(layout) };
    let memory = NonNull::new(memory.cast::<T>()).ok_or(OutOfMemory)?;
    // SAFETY: The memory is new, and its layout is that of `T`. If `make` panics,
    // the memory is lost, and nothing reads it.
    unsafe { memory.write(make()) };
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
    try_resize(&mut bytes, length)?;
    Ok(bytes)
}

/// Changes the length of a buffer. New bytes are zero.
///
/// # Errors
///
/// Returns an error if the allocation fails. The buffer is then as before.
pub fn try_resize(bytes: &mut Vec<u8>, length: usize) -> Result<(), OutOfMemory> {
    bytes.try_reserve_exact(length.saturating_sub(bytes.len()))?;
    bytes.resize(length, 0);
    Ok(())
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

/// Makes a string from characters.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_string(chars: impl IntoIterator<Item = char>) -> Result<String, OutOfMemory> {
    let mut text = String::new();
    for character in chars {
        text.try_reserve(character.len_utf8())?;
        text.push(character);
    }
    Ok(text)
}

/// Makes a string from bytes that are usually UTF-8. U+FFFD replaces the other
/// ones, as in [`String::from_utf8_lossy`].
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_lossy_string(bytes: &[u8]) -> Result<String, OutOfMemory> {
    let mut text = String::new();
    text.try_reserve_exact(bytes.len())?;
    for chunk in bytes.utf8_chunks() {
        text.try_reserve(chunk.valid().len() + char::REPLACEMENT_CHARACTER.len_utf8())?;
        text.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            text.push(char::REPLACEMENT_CHARACTER);
        }
    }
    Ok(text)
}

/// Makes a string from the result of `format_args!`.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_format(text: fmt::Arguments<'_>) -> Result<String, OutOfMemory> {
    /// A string whose growth can fail.
    struct Output(String);

    impl fmt::Write for Output {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.try_reserve(text.len()).map_err(|_| fmt::Error)?;
            self.0.push_str(text);
            Ok(())
        }
    }

    let mut output = Output(String::new());
    fmt::write(&mut output, text).map_err(|_| OutOfMemory)?;
    Ok(output.0)
}

/// Makes a vector from the values of an iterator.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_collect<T>(values: impl IntoIterator<Item = T>) -> Result<Vec<T>, OutOfMemory> {
    let mut collected = Vec::new();
    for value in values {
        try_push(&mut collected, value)?;
    }
    Ok(collected)
}

/// Splits a path at `separators` into its names. `..` goes up, and stays at the
/// root. `.` and an empty name mean nothing.
///
/// # Errors
///
/// Returns an error if the allocation fails.
pub fn try_path_names<'p>(path: &'p str, separators: &[char]) -> Result<Vec<&'p str>, OutOfMemory> {
    let mut names = Vec::new();
    for name in path.split(separators) {
        match name {
            "" | "." => {}
            ".." => {
                names.pop();
            }
            name => try_push(&mut names, name)?,
        }
    }
    Ok(names)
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

/// A value with several owners, as in an [`Arc`](alloc::sync::Arc).
///
/// The standard library has no `Arc::new` that returns an error if the
/// allocation fails.
pub struct Shared<T>(NonNull<SharedValue<T>>);

struct SharedValue<T> {
    owners: AtomicUsize,
    value: T,
}

// SAFETY: Each owner can read the value from its thread, and the last one drops
// it there. Thus the value must permit both, as for `Arc`.
#[expect(unsafe_code, reason = "a raw pointer is never `Send`")]
unsafe impl<T: Send + Sync> Send for Shared<T> {}
// SAFETY: See the implementation of `Send`.
#[expect(unsafe_code, reason = "a raw pointer is never `Sync`")]
unsafe impl<T: Send + Sync> Sync for Shared<T> {}

impl<T> Shared<T> {
    /// Moves `value` to the heap, with one owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the allocation fails. `value` is then dropped.
    pub fn try_new(value: T) -> Result<Self, OutOfMemory> {
        let value = try_box(SharedValue {
            owners: AtomicUsize::new(1),
            value,
        })?;
        Ok(Self(NonNull::from(Box::leak(value))))
    }

    #[expect(unsafe_code, reason = "the owners share one allocation")]
    fn inner(&self) -> &SharedValue<T> {
        // SAFETY: The allocation exists until its last owner is gone, and `self`
        // is an owner. Nobody gets a mutable reference before that.
        unsafe { self.0.as_ref() }
    }

    /// Returns whether both have the same value in memory.
    #[must_use]
    pub fn is_same(left: &Self, right: &Self) -> bool {
        left.0 == right.0
    }

    /// Returns whether `this` is the only owner. Another owner can go at the same
    /// time, so `false` can be old.
    #[must_use]
    pub fn is_only_owner(this: &Self) -> bool {
        this.inner().owners.load(Ordering::Acquire) == 1
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        let owners = self.inner().owners.fetch_add(1, Ordering::Relaxed);
        // Only a program that forgets its clones gets here. An overflow would
        // free the value while it is in use.
        assert!(
            owners < usize::MAX / 2,
            "a shared value has too many owners"
        );
        Self(self.0)
    }
}

impl<T> Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner().value
    }
}

impl<T> Drop for Shared<T> {
    #[expect(unsafe_code, reason = "the last owner frees the allocation")]
    fn drop(&mut self) {
        // The work of each other owner comes before the drop of the value.
        if self.inner().owners.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: The pointer comes from `Box::leak`, and this was the last
            // owner.
            drop(unsafe { Box::from_raw(self.0.as_ptr()) });
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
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

impl<T> Spare<T> {
    /// Drops all values, because a change made them invalid.
    ///
    /// The caller makes sure that no request puts an old value back later.
    pub fn clear(&self) {
        while self.take().is_some() {}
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
