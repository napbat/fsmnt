//! The locks of the kernel.

#![expect(unsafe_code, reason = "a lock of the system is an unsafe trait")]

use alloc::boxed::Box;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::memory::try_box;
use fsmnt_parser_core::sync::{LockRank, Locks, RawLock};

/// A lock that one thread has alone.
const ALONE: usize = usize::MAX;

/// Makes locks for a system with one thread. Such a lock can never open while the
/// thread waits for it, so a wait is a mistake and ends the kernel.
pub(super) const LOCKS: Locks = Locks::new(|rank| {
    let lock: Box<dyn RawLock> = try_box(OneThreadLock {
        rank,
        owners: AtomicUsize::new(0),
    })?;
    Ok(lock)
});

struct OneThreadLock {
    rank: LockRank,
    owners: AtomicUsize,
}

// SAFETY: `lock_exclusive` returns only if nobody has the lock, and `lock_shared` only
// if nobody has it alone. The atomic operations order the memory.
unsafe impl RawLock for OneThreadLock {
    fn lock_shared(&self) {
        let share = |owners| (owners != ALONE).then(|| owners + 1);
        let result = self
            .owners
            .try_update(Ordering::Acquire, Ordering::Relaxed, share);
        assert!(
            result.is_ok(),
            "a request waits for a lock of another one: {:?}",
            self.rank
        );
    }

    unsafe fn unlock_shared(&self) {
        self.owners.fetch_sub(1, Ordering::Release);
    }

    fn lock_exclusive(&self) {
        let result = self
            .owners
            .compare_exchange(0, ALONE, Ordering::Acquire, Ordering::Relaxed);
        assert!(
            result.is_ok(),
            "a request waits for a lock of another one: {:?}",
            self.rank
        );
    }

    unsafe fn unlock_exclusive(&self) {
        self.owners.store(0, Ordering::Release);
    }
}
