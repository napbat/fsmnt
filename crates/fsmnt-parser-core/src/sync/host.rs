use parking_lot::RawRwLock;
use parking_lot::lock_api::RawRwLock as Raw;

use super::RawLock;

/// The marks of a lock. A feature of `parking_lot` selects their types.
type SharedMark = <RawRwLock as Raw>::SharedGuard;
type ExclusiveMark = <RawRwLock as Raw>::ExclusiveGuard;

/// A lock of `parking_lot`. The guards of the `RwLock` in the standard library
/// borrow the lock, so they cannot serve a [`RawLock`].
pub(super) struct HostLock(RawRwLock);

impl Default for HostLock {
    fn default() -> Self {
        Self(RawRwLock::INIT)
    }
}

// SAFETY: The raw lock has the same contract.
#[expect(unsafe_code, reason = "the trait has a contract")]
unsafe impl RawLock for HostLock {
    fn lock_shared(&self) {
        // The mark has no state. Each unlock makes its own.
        let _mark = self.0.lock_shared();
    }

    unsafe fn unlock_shared(&self) {
        // SAFETY: The caller shares the lock.
        unsafe { self.0.unlock_shared(SharedMark::default()) };
    }

    fn lock_exclusive(&self) {
        let _mark = self.0.lock_exclusive();
    }

    unsafe fn unlock_exclusive(&self) {
        // SAFETY: The caller has the lock alone.
        unsafe { self.0.unlock_exclusive(ExclusiveMark::default()) };
    }
}
