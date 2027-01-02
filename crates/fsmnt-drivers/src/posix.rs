//! What the filesystems of Unix have in common: types of files, and attributes.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string};
use fsmnt_vfs::{Detail, ListOutcome, TimeRule};

/// Gives a listed entry or an attribute to a function of the caller, which cannot fail. The
/// first error ends the listing, and [`finish`](Self::finish) returns it.
pub(crate) struct Attempt<E>(Result<(), E>);

impl<E> Attempt<E> {
    pub(crate) const fn new() -> Self {
        Self(Ok(()))
    }

    /// Stops the listing if the step failed.
    pub(crate) fn step(&mut self, step: Result<ControlFlow<()>, E>) -> ControlFlow<()> {
        step.unwrap_or_else(|error| {
            self.0 = Err(error);
            ControlFlow::Break(())
        })
    }

    /// Returns how the listing ended, which the parser tells in `flow`.
    pub(crate) fn finish(self, flow: ControlFlow<()>) -> Result<ListOutcome, E> {
        self.0.map(|()| match flow {
            ControlFlow::Continue(()) => ListOutcome::End,
            ControlFlow::Break(()) => ListOutcome::Stopped,
        })
    }
}

/// Returns a name as text. Only a name that is not UTF-8 needs memory.
pub(crate) fn text(name: &[u8]) -> Result<Cow<'_, str>, OutOfMemory> {
    match str::from_utf8(name) {
        Ok(name) => Ok(Cow::Borrowed(name)),
        Err(_) => try_lossy_string(name).map(Cow::Owned),
    }
}

/// Copies the bytes of an attribute from `offset`, and returns their number.
pub(crate) fn copy_from(value: &[u8], offset: u64, buffer: &mut [u8]) -> usize {
    let rest = usize::try_from(offset)
        .ok()
        .and_then(|offset| value.get(offset..))
        .unwrap_or_default();
    let count = rest.len().min(buffer.len());
    buffer[..count].copy_from_slice(&rest[..count]);
    count
}

/// Returns a fact that can be out of the range of this library.
pub(crate) fn known<T>(value: Option<T>) -> Detail<T> {
    value.map_or(Detail::Unknown, Detail::Known)
}

/// The rule of a format whose times have nanoseconds, and a larger range than
/// [`DateTime`] has.
pub(crate) const fn nanosecond_times() -> TimeRule {
    TimeRule {
        resolution: 1,
        first: DateTime::<Utc>::MIN_UTC,
        last: DateTime::<Utc>::MAX_UTC,
    }
}

/// Returns the name of an attribute with its class.
pub(crate) fn joined(prefix: &str, name: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut whole = Vec::new();
    whole.try_reserve_exact(prefix.len() + name.len())?;
    whole.extend_from_slice(prefix.as_bytes());
    whole.extend_from_slice(name);
    Ok(whole)
}
