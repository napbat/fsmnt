//! Locks that a thread can hold while it waits for a device.
//!
//! A writer needs such a lock: a change of the metadata reads and writes several
//! blocks, and no other change can come in between. A thread that waits for it
//! must sleep, and only the system knows how. So the system gives the lock
//! through [`Locks`]. With `std`, the default is a lock of the standard library.
//!
//! A reader of a volume that nothing changes needs no lock.

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::fmt;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};

use crate::ErrorKind;
use crate::io;
use crate::memory::OutOfMemory;

/// A lock of the system. Many threads can share it, or one has it alone.
///
/// A thread that waits must sleep or let other threads run. Waiting threads that
/// want the lock alone should get it before new ones that share it, so that they
/// do not wait without an end.
///
/// An `ERESOURCE` of Windows and an `rw_semaphore` of Linux are such locks. Both must
/// stay at one address, which the [`Box`] of [`Locks`] gives.
///
/// # In a kernel
///
/// - The thread that locks also unlocks, and it holds no lock two times. So a lock
///   function can enter a critical region (`KeEnterCriticalRegion`), and the unlock
///   function can leave it.
/// - Call the library only where a thread can sleep, at `PASSIVE_LEVEL` on Windows.
/// - A thread can allocate while it holds a lock. If the system can call the volume to
///   get memory, prevent that around each call of the library, on Linux with
///   `memalloc_nofs_save`.
/// - There is no function that only tries. Thus a request that must not wait, such as
///   fast I/O with `Wait` unset, goes to a thread that can.
///
/// # Safety
///
/// While a thread has the lock alone, no other thread has it in any way. The work
/// of a thread before its unlock is visible to each thread that locks later. A
/// program can forget a guard, so the drop of a lock that is not open must be sound.
#[expect(
    unsafe_code,
    reason = "the access to a locked value relies on the lock of the system"
)]
pub unsafe trait RawLock: Send + Sync {
    /// Waits until the calling thread shares the lock.
    fn lock_shared(&self);

    /// Gives back a shared lock.
    ///
    /// # Safety
    ///
    /// The calling thread shares the lock.
    unsafe fn unlock_shared(&self);

    /// Waits until the calling thread has the lock alone.
    fn lock_exclusive(&self);

    /// Gives back the lock.
    ///
    /// # Safety
    ///
    /// The calling thread has the lock alone.
    unsafe fn unlock_exclusive(&self);
}

/// What a [`Lock`] protects. A thread takes its locks in the order of these values, and
/// never holds two of the same rank.
///
/// A system that checks the order of locks needs this. Linux puts all locks that one
/// line makes into one class, and reports a thread that holds two of a class. So give
/// each rank a class of its own (`lockdep_set_class`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum LockRank {
    /// An open file.
    File,
    /// The length of an open file, and the space that it has.
    FileGrowth,
    /// The journal of a volume. A commit writes without the lock of the metadata.
    Journal,
    /// The metadata of a volume.
    Metadata,
    /// The tables of a disk image.
    Image,
    /// A part of a device.
    Device,
}

/// Why there is no new lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The system has no memory for it.
    OutOfMemory,
    /// The program did not say how to make a lock, and there is no `std`.
    NoSource,
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfMemory => "out of memory",
            Self::NoSource => "a volume that changes needs a lock of the system",
        })
    }
}

impl core::error::Error for LockError {}

impl From<OutOfMemory> for LockError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<LockError> for io::Error {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => ErrorKind::OutOfMemory.into(),
            LockError::NoSource => ErrorKind::Other.with_error(error),
        }
    }
}

/// How to make the locks of a volume.
#[derive(Clone, Copy)]
pub struct Locks(fn(LockRank) -> Result<Box<dyn RawLock>, LockError>);

impl Locks {
    /// The locks of the standard library. Without `std` there is no lock, and
    /// each [`Lock::new`] returns [`LockError::NoSource`].
    pub const DEFAULT: Self = Self(default_lock);

    /// Makes each lock with a function of the system. Use
    /// [`try_box`](crate::memory::try_box) in it.
    #[must_use]
    pub const fn new(make: fn(LockRank) -> Result<Box<dyn RawLock>, LockError>) -> Self {
        Self(make)
    }
}

impl Default for Locks {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Debug for Locks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Locks").finish_non_exhaustive()
    }
}

/// Two values are equal if they make a lock with the same function.
impl PartialEq for Locks {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for Locks {}

#[cfg(not(feature = "std"))]
fn default_lock(_rank: LockRank) -> Result<Box<dyn RawLock>, LockError> {
    Err(LockError::NoSource)
}

#[cfg(feature = "std")]
fn default_lock(_rank: LockRank) -> Result<Box<dyn RawLock>, LockError> {
    Ok(crate::memory::try_box(host::HostLock::default())?)
}

/// A value behind a lock of the system.
///
/// A thread can hold a guard during I/O. It must not lock the same value again
/// before it drops the guard, also not to share it: a thread that waits to have
/// the value alone can be in between, and then both wait for ever.
pub struct Lock<T> {
    raw: Box<dyn RawLock>,
    value: UnsafeCell<T>,
}

// SAFETY: The lock gives the value to one thread alone, or a shared reference to
// several threads. That is what an `RwLock` does, and it has the same bounds.
#[expect(unsafe_code, reason = "an `UnsafeCell` is never `Sync`")]
unsafe impl<T: Send + Sync> Sync for Lock<T> {}

impl<T> Lock<T> {
    /// Puts `value` behind a new lock. `rank` tells the order of the locks.
    ///
    /// # Errors
    ///
    /// Returns an error if the system gives no lock.
    pub fn new(locks: Locks, rank: LockRank, value: T) -> Result<Self, LockError> {
        Ok(Self {
            raw: (locks.0)(rank)?,
            value: UnsafeCell::new(value),
        })
    }

    /// Waits until no thread has the value alone, and shares it.
    pub fn share(&self) -> SharedGuard<'_, T> {
        self.raw.lock_shared();
        SharedGuard {
            lock: self,
            thread: PhantomData,
        }
    }

    /// Waits until no other thread uses the value.
    pub fn lock(&self) -> Guard<'_, T> {
        self.raw.lock_exclusive();
        Guard {
            lock: self,
            thread: PhantomData,
        }
    }

    /// Returns the value without a wait, because nobody else has the lock.
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

impl<T> fmt::Debug for Lock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lock").finish_non_exhaustive()
    }
}

/// Keeps a guard in the thread that locked, because only that thread can unlock.
type OneThread = *const ();

/// Shares the value of a [`Lock`] until the drop. It cannot go to another thread:
///
/// ```compile_fail,E0277
/// use fsmnt_parser_core::sync::SharedGuard;
///
/// fn sends<T: Send>() {}
/// sends::<SharedGuard<'static, u8>>();
/// ```
#[must_use = "the drop of the guard opens the lock"]
pub struct SharedGuard<'a, T> {
    lock: &'a Lock<T>,
    thread: PhantomData<OneThread>,
}

// SAFETY: A shared reference to the guard gives only a `&T`.
#[expect(unsafe_code, reason = "only the drop needs the thread of the guard")]
unsafe impl<T: Send + Sync> Sync for SharedGuard<'_, T> {}

impl<T> Deref for SharedGuard<'_, T> {
    type Target = T;

    #[expect(unsafe_code, reason = "the lock protects the value")]
    fn deref(&self) -> &T {
        // SAFETY: This thread shares the lock, so nobody has a mutable reference.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for SharedGuard<'_, T> {
    #[expect(unsafe_code, reason = "the contract of `RawLock`")]
    fn drop(&mut self) {
        // SAFETY: The guard exists only while this thread shares the lock.
        unsafe { self.lock.raw.unlock_shared() };
    }
}

impl<T> fmt::Debug for SharedGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedGuard").finish_non_exhaustive()
    }
}

/// Has the value of a [`Lock`] alone until the drop. It cannot go to another thread:
///
/// ```compile_fail,E0277
/// use fsmnt_parser_core::sync::Guard;
///
/// fn sends<T: Send>() {}
/// sends::<Guard<'static, u8>>();
/// ```
#[must_use = "the drop of the guard opens the lock"]
pub struct Guard<'a, T> {
    lock: &'a Lock<T>,
    thread: PhantomData<OneThread>,
}

// SAFETY: A shared reference to the guard gives only a `&T`.
#[expect(unsafe_code, reason = "only the drop needs the thread of the guard")]
unsafe impl<T: Send + Sync> Sync for Guard<'_, T> {}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    #[expect(unsafe_code, reason = "the lock protects the value")]
    fn deref(&self) -> &T {
        // SAFETY: This thread has the lock alone.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    #[expect(unsafe_code, reason = "the lock protects the value")]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: This thread has the lock alone, and `self` is borrowed mutably.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    #[expect(unsafe_code, reason = "the contract of `RawLock`")]
    fn drop(&mut self) {
        // SAFETY: The guard exists only while this thread has the lock alone.
        unsafe { self.lock.raw.unlock_exclusive() };
    }
}

impl<T> fmt::Debug for Guard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard").finish_non_exhaustive()
    }
}

/// The lock for a program.
#[cfg(feature = "std")]
mod host;

#[cfg(all(test, feature = "std"))]
mod tests;
