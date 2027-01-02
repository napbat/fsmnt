//! Bytes that can hold key material.

use core::fmt;

/// Bytes whose `Debug` output is only their number.
#[derive(Clone, Copy)]
pub(crate) struct Redacted<T>(pub(crate) T);

impl<T: AsRef<[u8]>> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{} bytes redacted]", self.0.as_ref().len())
    }
}
