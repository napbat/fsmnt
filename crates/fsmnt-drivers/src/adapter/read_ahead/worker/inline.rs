//! The reads in the thread of the caller, at the time when it needs the answer.

use fsmnt_parser_core::io::ReadAt;

use super::{Answer, Request, perform};

/// The most requests that can wait at one time.
const REQUESTS: usize = 2;

/// The source, and the reads that are still to do.
pub(in crate::adapter::read_ahead) struct Worker<'s> {
    source: &'s dyn ReadAt,
    /// The oldest request is the first one.
    waiting: [Option<Request>; REQUESTS],
}

impl Worker<'_> {
    /// Adds one more read to do, and returns whether the worker takes it.
    pub(in crate::adapter::read_ahead) fn ask(&mut self, request: Request) -> bool {
        let free = self.waiting.iter_mut().find(|place| place.is_none());
        free.map(|place| *place = Some(request)).is_some()
    }

    /// Does the oldest request that has no answer yet. `None` if there is none.
    pub(in crate::adapter::read_ahead) fn answer(&mut self) -> Option<Answer> {
        let request = self.waiting[0].take()?;
        self.waiting.rotate_left(1);
        Some(perform(self.source, request))
    }
}

/// Calls `scan` with a worker that reads `source`.
pub(in crate::adapter::read_ahead) fn with_worker<T>(
    source: &dyn ReadAt,
    scan: impl FnOnce(Worker<'_>) -> T,
) -> T {
    scan(Worker {
        source,
        waiting: [const { None }; REQUESTS],
    })
}
