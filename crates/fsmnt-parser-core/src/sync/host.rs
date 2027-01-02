use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use super::RawLock;

/// Who has the lock, and who wants it alone.
#[derive(Default)]
struct State {
    sharing: usize,
    is_exclusive: bool,
    /// The threads that wait to have the lock alone. New threads that share wait
    /// behind them.
    waiting: usize,
}

/// A lock with the functions of the standard library. The guards of its `RwLock`
/// borrow the lock, so they cannot serve a [`RawLock`].
#[derive(Default)]
pub(super) struct HostLock {
    state: Mutex<State>,
    changed: Condvar,
}

impl HostLock {
    fn state(&self) -> MutexGuard<'_, State> {
        // No code that can panic runs while the state is inconsistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(
        &self,
        state: MutexGuard<'a, State>,
        is_busy: impl Fn(&State) -> bool,
    ) -> MutexGuard<'a, State> {
        self.changed
            .wait_while(state, |state| is_busy(state))
            .unwrap_or_else(PoisonError::into_inner)
    }
}

// SAFETY: `lock_exclusive` returns only if nobody has the lock, and both lock
// functions wait while one thread has it alone. The mutex orders the memory.
#[expect(unsafe_code, reason = "the trait has a contract")]
unsafe impl RawLock for HostLock {
    fn lock_shared(&self) {
        let busy = |state: &State| state.is_exclusive || state.waiting > 0;
        self.wait(self.state(), busy).sharing += 1;
    }

    unsafe fn unlock_shared(&self) {
        let mut state = self.state();
        state.sharing -= 1;
        if state.sharing == 0 {
            self.changed.notify_all();
        }
    }

    fn lock_exclusive(&self) {
        let mut state = self.state();
        state.waiting += 1;
        let mut state = self.wait(state, |state| state.is_exclusive || state.sharing > 0);
        state.waiting -= 1;
        state.is_exclusive = true;
    }

    unsafe fn unlock_exclusive(&self) {
        self.state().is_exclusive = false;
        self.changed.notify_all();
    }
}
