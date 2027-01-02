//! The changes of a volume that are not durable yet.
//!
//! A filesystem can hold changes in memory. So a mount calls
//! [`WritableFilesystem::sync`] some seconds after a change, when a program asks for it,
//! and at the end.

use std::io;
use std::ops::Deref;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fsmnt_vfs::{FsError, FsResult, OpenedFile, TargetFilesystem, WritableFilesystem};
use tracing::warn;

use crate::volume::writer;

/// How long a change stays in memory at most. Linux uses the same time for ext4.
pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Knows whether a volume has changes that are not durable, and stores them.
pub(crate) struct Changes {
    fs: Arc<dyn TargetFilesystem>,
    /// Lets one flush run at a time. A program that waits for it then finds its change
    /// stored. Other requests go on, because they do not take this lock.
    turn: Mutex<()>,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    /// When the first change came that no flush stored.
    since: Option<Instant>,
    /// The error of a flush that no program asked for. The next program that asks for
    /// one gets it.
    error: Option<FsError>,
    is_over: bool,
}

/// The write side of a volume during a change. Its drop records the change.
pub(crate) struct Change<'a> {
    writer: &'a dyn WritableFilesystem,
    changes: &'a Changes,
}

impl<'a> Deref for Change<'a> {
    type Target = dyn WritableFilesystem + 'a;

    fn deref(&self) -> &Self::Target {
        self.writer
    }
}

impl Drop for Change<'_> {
    fn drop(&mut self) {
        // This comes after the change, so a flush that starts later stores it. A failed
        // change counts too, because a part of it can be there.
        let mut state = self.changes.state();
        if state.since.is_none() {
            state.since = Some(Instant::now());
            self.changes.changed.notify_all();
        }
    }
}

impl Changes {
    pub(crate) fn new(fs: Arc<dyn TargetFilesystem>) -> Arc<Self> {
        Arc::new(Self {
            fs,
            turn: Mutex::default(),
            state: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    /// Returns the write side for a change.
    pub(crate) fn begin(&self) -> FsResult<Change<'_>> {
        Ok(Change {
            writer: writer(&*self.fs)?,
            changes: self,
        })
    }

    /// Makes each complete change durable, because a program asks for it.
    ///
    /// Returns also the error of an earlier flush that no program asked for.
    pub(crate) fn sync(&self) -> FsResult<()> {
        let earlier = self.state().error.take();
        self.flush()?;
        earlier.map_or(Ok(()), Err)
    }

    /// Makes one file durable, because a program asks for it. The changes of other files
    /// still wait for their time.
    ///
    /// Returns also the error of an earlier flush that no program asked for.
    pub(crate) fn sync_file(&self, file: &OpenedFile) -> FsResult<()> {
        let earlier = self.state().error.take();
        writer(&*self.fs)?.sync_open_file(file)?;
        earlier.map_or(Ok(()), Err)
    }

    fn flush(&self) -> FsResult<()> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        if self.state().since.take().is_none() {
            return Ok(());
        }
        let result = writer(&*self.fs)?.sync();
        if result.is_err() {
            // The changes are still there, so try again later.
            self.state().since.get_or_insert_with(Instant::now);
        }
        result
    }

    /// Stores the changes `interval` after the first one, until the end.
    fn run(&self, interval: Duration) {
        while self.wait(interval) {
            if let Err(error) = self.flush() {
                let mut state = self.state();
                if state.error.is_none() {
                    warn!(%error, "could not make the changes of the volume durable");
                }
                state.error = Some(error);
            }
        }
    }

    /// Waits until a change is `interval` old. Returns `false` at the end.
    fn wait(&self, interval: Duration) -> bool {
        let mut state = self.state();
        loop {
            if state.is_over {
                return false;
            }
            let Some(since) = state.since else {
                state = self.changed.wait(state).unwrap();
                continue;
            };
            let rest = interval.saturating_sub(since.elapsed());
            if rest.is_zero() {
                return true;
            }
            (state, _) = self.changed.wait_timeout(state, rest).unwrap();
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

/// The thread that stores the changes of a mounted volume.
pub(crate) struct Flusher {
    changes: Arc<Changes>,
    /// `None` only after the end.
    thread: Option<JoinHandle<()>>,
}

impl Flusher {
    pub(crate) fn start(changes: Arc<Changes>, interval: Duration) -> io::Result<Self> {
        let thread = thread::Builder::new().name("fsmnt-flush".to_string());
        let thread = thread.spawn({
            let changes = Arc::clone(&changes);
            move || changes.run(interval)
        })?;
        Ok(Self {
            changes,
            thread: Some(thread),
        })
    }

    /// Stores the last changes, when no request comes any more.
    pub(crate) fn finish(mut self) -> FsResult<()> {
        self.stop();
        self.changes.sync()
    }

    fn stop(&mut self) {
        self.changes.state().is_over = true;
        self.changes.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            // The panic of a flush is in the log already.
            let _ = thread.join();
        }
    }
}

/// Without [`finish`](Flusher::finish), the volume was never there.
impl Drop for Flusher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests;
