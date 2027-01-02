//! The reads on a second thread.

use std::marker::PhantomData;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use fsmnt_parser_core::io::ReadAt;

use super::{Answer, Request, perform};

/// The side of the caller. It lives as long as the thread, which borrows the
/// source.
pub(in crate::adapter::read_ahead) struct Worker<'s> {
    requests: Sender<Request>,
    answers: Receiver<Answer>,
    source: PhantomData<&'s ()>,
}

impl Worker<'_> {
    /// Gives the thread one more read to do, and returns whether the thread
    /// takes it. It only ends early if the source panics, or if the system has no
    /// thread for it.
    pub(in crate::adapter::read_ahead) fn ask(&mut self, request: Request) -> bool {
        self.requests.send(request).is_ok()
    }

    /// Waits for the answer to the oldest request that has none yet. `None` if
    /// the thread ended.
    pub(in crate::adapter::read_ahead) fn answer(&mut self) -> Option<Answer> {
        self.answers.recv().ok()
    }
}

/// Answers each request in its order, until nobody can ask any more.
fn serve(source: &dyn ReadAt, requests: Receiver<Request>, answers: &Sender<Answer>) {
    for request in requests {
        if answers.send(perform(source, request)).is_err() {
            return;
        }
    }
}

/// Calls `scan` with a worker that reads `source`.
pub(in crate::adapter::read_ahead) fn with_worker<T>(
    source: &dyn ReadAt,
    scan: impl FnOnce(Worker<'_>) -> T,
) -> T {
    thread::scope(|scope| {
        let (requests, received) = mpsc::channel();
        let (sender, answers) = mpsc::channel();
        // Without a thread, `received` is gone and each request fails. The reader
        // then reads in the thread of the caller.
        let _ = thread::Builder::new().spawn_scoped(scope, move || {
            serve(source, received, &sender);
        });
        // The thread ends when `scan` drops its side of the channel.
        scan(Worker {
            requests,
            answers,
            source: PhantomData,
        })
    })
}
