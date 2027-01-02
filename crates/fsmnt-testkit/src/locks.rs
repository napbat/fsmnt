//! Locks that check how a volume uses them.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::ops::Range;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Condvar, Mutex, PoisonError};

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};
use fsmnt_parser_core::sync::{LockRank, Locks, RawLock};

thread_local! {
    /// The locks of this thread, with one bit for each rank. It needs no allocation,
    /// so it does not change what a test counts.
    static HELD: Cell<u8> = const { Cell::new(0) };

    /// What waits for a moment of this thread without a lock. See [`at_unlock`].
    static PAUSE: RefCell<Option<Pause>> = const { RefCell::new(None) };
}

const fn bit(rank: LockRank) -> u8 {
    1 << rank as u8
}

/// Returns locks that also work without the feature `std` of the other crates.
///
/// A thread panics if it takes a lock in the wrong order, or a second one of the same
/// [`LockRank`]. Such a thread can wait for ever, but a test sees that only by chance.
#[must_use]
pub fn checked_locks() -> Locks {
    Locks::new(|rank| {
        let lock: Box<dyn RawLock> = fsmnt_parser_core::memory::try_box(CheckedLock {
            rank,
            state: Mutex::default(),
            changed: Condvar::new(),
        })?;
        Ok(lock)
    })
}

/// A thread that stops at one of its unlocks.
struct Pause {
    /// The unlocks before that one.
    left: usize,
    reached: Sender<()>,
    /// Nobody sends. The other end is gone when the thread can go on.
    end: Receiver<()>,
}

fn pause() {
    let now = PAUSE.with_borrow_mut(|pause| {
        let left = &mut pause.as_mut()?.left;
        if *left == 0 {
            return pause.take();
        }
        *left -= 1;
        None
    });
    if let Some(pause) = now {
        pause.reached.send(()).expect("the other thread waits");
        // The result is always an error, because the sender only goes away.
        let _ = pause.end.recv();
    }
}

/// Runs `operation`, and all of `other` in between, in another thread: after the unlock
/// `number` of `operation`, from 0, that leaves it without a lock. Returns whether
/// `operation` has so many.
///
/// A system can stop a thread there for any time. Open the volume with
/// [`checked_locks`], and try each number until the result is `false`. Then no order of
/// the two is left to chance.
///
/// # Panics
///
/// Panics if `operation` or `other` panics.
pub fn at_unlock(number: usize, operation: impl FnOnce(), other: impl FnOnce() + Send) -> bool {
    let (reached, start) = channel();
    let (done, end) = channel();
    std::thread::scope(|scope| {
        let other = scope.spawn(move || {
            let _done = done;
            let is_reached = start.recv().is_ok();
            if is_reached {
                other();
            }
            is_reached
        });
        PAUSE.set(Some(Pause {
            left: number,
            reached,
            end,
        }));
        operation();
        PAUSE.set(None);
        other.join().expect("the other thread")
    })
}

struct CheckedLock {
    rank: LockRank,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    sharing: usize,
    is_exclusive: bool,
    /// The threads that wait to have the lock alone. They go first.
    waiting: usize,
}

impl CheckedLock {
    fn lock(&self, is_busy: impl Fn(&State) -> bool, take: impl FnOnce(&mut State)) {
        let held = HELD.get();
        assert!(
            held < bit(self.rank),
            "a thread takes a lock of the rank {:?}, but has one of this rank or a later one",
            self.rank
        );
        HELD.set(held | bit(self.rank));
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self
            .changed
            .wait_while(state, |state| is_busy(state))
            .unwrap_or_else(PoisonError::into_inner);
        take(&mut state);
    }

    fn unlock(&self, give: impl FnOnce(&mut State)) {
        give(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner));
        self.changed.notify_all();
        HELD.set(HELD.get() & !bit(self.rank));
        if HELD.get() == 0 {
            pause();
        }
    }
}

// SAFETY: `lock` returns only when `is_busy` is false, and both conditions are true
// while a thread has the lock alone. The mutex orders the memory.
#[expect(unsafe_code, reason = "the trait has a contract")]
unsafe impl RawLock for CheckedLock {
    fn lock_shared(&self) {
        let is_busy = |state: &State| state.is_exclusive || state.waiting > 0;
        self.lock(is_busy, |state| state.sharing += 1);
    }

    unsafe fn unlock_shared(&self) {
        self.unlock(|state| state.sharing -= 1);
    }

    fn lock_exclusive(&self) {
        let wait = |change: fn(&mut usize)| {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            change(&mut state.waiting);
        };
        wait(|waiting| *waiting += 1);
        let is_busy = |state: &State| state.is_exclusive || state.sharing > 0;
        self.lock(is_busy, |state| {
            state.waiting -= 1;
            state.is_exclusive = true;
        });
    }

    unsafe fn unlock_exclusive(&self) {
        self.unlock(|state| state.is_exclusive = false);
    }
}

/// A source that finds a lock of the metadata during I/O for the content of files.
///
/// Open the volume with [`checked_locks`]. A thread that reads or writes a byte of
/// `data` panics if it holds a lock of the rank [`LockRank::Metadata`], because then
/// the other requests wait for the device too.
pub struct DataSource<S> {
    inner: S,
    data: Range<u64>,
}

impl<S> DataSource<S> {
    /// Makes a source. `data` must hold only content of files, no metadata.
    pub const fn new(inner: S, data: Range<u64>) -> Self {
        Self { inner, data }
    }

    fn check(&self, offset: u64, length: usize) {
        if offset < self.data.end && self.data.start < offset.saturating_add(length as u64) {
            let is_held = HELD.get() & bit(LockRank::Metadata) != 0;
            assert!(
                !is_held,
                "a thread has the lock of the metadata during I/O for data at {offset}"
            );
        }
    }
}

impl<S> fmt::Debug for DataSource<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataSource")
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

impl<S: ReadAt> ReadAt for DataSource<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.check(offset, buffer.len());
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.inner.size()
    }
}

impl<S: WriteAt> WriteAt for DataSource<S> {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        self.check(offset, data.len());
        self.inner.write_at(offset, data)
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use fsmnt_parser_core::sync::Lock;

    use super::*;

    fn lock(rank: LockRank) -> Lock<u32> {
        Lock::new(checked_locks(), rank, 0).expect("lock")
    }

    #[test]
    fn the_lock_excludes_other_threads() {
        let lock = lock(LockRank::File);
        crate::stress(4, 500, |_, _| {
            let before = *lock.share();
            let mut value = lock.lock();
            assert!(*value >= before);
            let next = *value + 1;
            std::thread::yield_now();
            *value = next;
        });
        assert_eq!(*lock.share(), 2000);
    }

    #[test]
    #[should_panic(expected = "takes a lock of the rank File")]
    fn a_wrong_order_is_found() {
        let (file, metadata) = (lock(LockRank::File), lock(LockRank::Metadata));
        let _metadata = metadata.share();
        let _file = file.share();
    }

    #[test]
    fn another_thread_runs_after_each_unlock() {
        let (file, metadata) = (lock(LockRank::File), lock(LockRank::Metadata));
        let change = || {
            drop((file.lock(), metadata.lock()));
            *file.lock() += 1;
        };
        let seen = Mutex::new(Vec::new());
        let look = || {
            seen.lock()
                .expect("lock")
                .push((*file.share(), *metadata.share()));
        };
        let mut number = 0;
        while at_unlock(number, change, look) {
            number += 1;
        }
        assert_eq!(*seen.lock().expect("lock"), [(0, 0), (2, 0)]);
    }

    #[test]
    fn only_data_under_the_lock_of_the_metadata_is_an_error() {
        let source = DataSource::new(vec![0_u8; 8], 4..8);
        let (file, metadata) = (lock(LockRank::File), lock(LockRank::Metadata));
        let _file = file.lock();
        source.read_exact_at(4, &mut [0]).expect("no metadata lock");
        let _metadata = metadata.share();
        source.read_exact_at(0, &mut [0; 4]).expect("metadata");
        let read = || source.read_exact_at(3, &mut [0; 2]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(read));
        assert!(result.is_err());
    }
}
