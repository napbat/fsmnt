//! A source that waits on command.

use std::fmt;
use std::ops::Range;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};

/// After this time, a test that waits has failed.
const LIMIT: Duration = Duration::from_secs(20);

/// A source whose requests wait while its [`Gate`] is closed for their bytes.
pub struct BlockingSource<S> {
    inner: S,
    gate: Gate,
}

impl<S> fmt::Debug for BlockingSource<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockingSource")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

/// Controls a [`BlockingSource`], also after a reader took the source.
#[derive(Clone, Debug, Default)]
pub struct Gate(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct State {
    closed: Range<u64>,
    /// Whether reads go through the closed gate.
    only_writes: bool,
    waiting: usize,
}

impl<S> BlockingSource<S> {
    /// Makes a source with an open gate.
    pub fn new(inner: S) -> (Self, Gate) {
        let gate = Gate::default();
        let source = Self {
            inner,
            gate: gate.clone(),
        };
        (source, gate)
    }
}

impl Gate {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pass(&self, offset: u64, length: usize, is_write: bool) {
        let end = offset.saturating_add(length as u64);
        let is_closed = |state: &mut State| {
            (is_write || !state.only_writes)
                && offset < state.closed.end
                && state.closed.start < end
        };
        let mut state = self.state();
        if !is_closed(&mut state) {
            return;
        }
        state.waiting += 1;
        self.0.changed.notify_all();
        let mut state = self
            .0
            .changed
            .wait_while(state, is_closed)
            .unwrap_or_else(PoisonError::into_inner);
        state.waiting -= 1;
    }

    /// Shows that `second` finishes while `first` waits for its bytes. Returns
    /// both results.
    ///
    /// `first` must read or write bytes of `closed`, and `second` must not. Both run in
    /// threads of their own.
    ///
    /// # Panics
    ///
    /// Panics if `first` does not reach the source or if `second` waits for
    /// `first`, each after 20 seconds, or if one of them panics.
    pub fn finishes_during<A: Send, B: Send>(
        &self,
        closed: Range<u64>,
        first: impl FnOnce() -> A + Send,
        second: impl FnOnce() -> B + Send,
    ) -> (A, B) {
        self.run(closed, false, first, second)
    }

    /// Does the same as [`finishes_during`](Self::finishes_during), but only the writes
    /// to `closed` wait. So `second` can read these bytes.
    ///
    /// # Panics
    ///
    /// See [`finishes_during`](Self::finishes_during).
    pub fn finishes_during_write<A: Send, B: Send>(
        &self,
        closed: Range<u64>,
        first: impl FnOnce() -> A + Send,
        second: impl FnOnce() -> B + Send,
    ) -> (A, B) {
        self.run(closed, true, first, second)
    }

    fn run<A: Send, B: Send>(
        &self,
        closed: Range<u64>,
        only_writes: bool,
        first: impl FnOnce() -> A + Send,
        second: impl FnOnce() -> B + Send,
    ) -> (A, B) {
        {
            let mut state = self.state();
            state.closed = closed;
            state.only_writes = only_writes;
        }
        std::thread::scope(|scope| {
            // An open gate lets all threads end, also after a panic below.
            let _open = OpenOnDrop(self);
            let first = scope.spawn(first);
            let (state, timeout) = self
                .0
                .changed
                .wait_timeout_while(self.state(), LIMIT, |state| state.waiting == 0)
                .unwrap_or_else(PoisonError::into_inner);
            drop(state);
            assert!(
                !timeout.timed_out(),
                "the first request does not reach the closed bytes"
            );

            let (sender, receiver) = mpsc::channel();
            scope.spawn(move || sender.send(second()));
            let second = match receiver.recv_timeout(LIMIT) {
                Ok(second) => second,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    panic!("the second request waits for the first one")
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the second request panics"),
            };
            assert_eq!(self.state().waiting, 1, "the first request does not wait");
            self.open();
            let first = first
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            (first, second)
        })
    }

    fn open(&self) {
        self.state().closed = 0..0;
        self.0.changed.notify_all();
    }
}

struct OpenOnDrop<'g>(&'g Gate);

impl Drop for OpenOnDrop<'_> {
    fn drop(&mut self) {
        self.0.open();
    }
}

impl<S: ReadAt> ReadAt for BlockingSource<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.gate.pass(offset, buffer.len(), false);
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.inner.size()
    }
}

impl<S: WriteAt> WriteAt for BlockingSource<S> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        self.gate.pass(offset, data.len(), true);
        self.inner.write_at(offset, data)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_for_other_bytes_goes_through() {
        let (source, gate) = BlockingSource::new(vec![1_u8, 2, 3, 4]);
        let read = |offset| {
            let mut byte = [0];
            source.read_exact_at(offset, &mut byte).map(|()| byte[0])
        };
        let (first, second) = gate.finishes_during(1..2, || read(1), || read(2));
        assert_eq!((first.expect("read"), second.expect("read")), (2, 3));
        assert_eq!(read(1).expect("the gate is open"), 2);
    }
}
