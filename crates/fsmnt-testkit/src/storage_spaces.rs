//! Storage pools of Windows, from the description of the format.

pub mod disk;
pub mod log;
pub mod pool;
pub mod record;

/// Changes a small number to a length in memory.
///
/// # Panics
///
/// Panics if the number does not fit.
pub fn size(number: impl Into<u64>) -> usize {
    usize::try_from(number.into()).expect("a small number")
}
