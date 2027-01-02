//! Who reads the next window: a second thread with `std`, and the caller without
//! it.

#[cfg(not(feature = "std"))]
mod inline;
#[cfg(feature = "std")]
mod thread;

#[cfg(not(feature = "std"))]
pub(super) use inline::{Worker, with_worker};
#[cfg(feature = "std")]
pub(super) use thread::{Worker, with_worker};

use alloc::vec::Vec;
use core::time::Duration;

use fsmnt_parser_core::io::{self, ReadAt};

use crate::adapter::read_full_at;

/// A part of the source to read.
pub(super) struct Request {
    pub(super) start: u64,
    /// The read fills its whole length.
    pub(super) buffer: Vec<u8>,
}

/// What the source has for a [`Request`].
pub(super) struct Answer {
    /// The number of bytes.
    pub(super) result: io::Result<usize>,
    pub(super) buffer: Vec<u8>,
    /// How long the read took. Without `std` there is no clock.
    pub(super) duration: Option<Duration>,
}

/// Reads what the request asks for.
pub(super) fn perform(source: &dyn ReadAt, request: Request) -> Answer {
    let Request { start, mut buffer } = request;
    #[cfg(feature = "std")]
    let begin = std::time::Instant::now();
    let result = read_full_at(source, start, &mut buffer);
    Answer {
        result,
        buffer,
        #[cfg(feature = "std")]
        duration: Some(begin.elapsed()),
        #[cfg(not(feature = "std"))]
        duration: None,
    }
}
