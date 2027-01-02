//! The present time, for the timestamps that a driver writes.

use core::fmt;

use chrono::{DateTime, Utc};

/// Tells a driver the present time.
///
/// The default is the clock of the system with the feature `std`. Without it
/// there is no clock, so the default is always the start of 1970, and a format
/// that cannot store this time uses its own first one. A driver in a kernel
/// gives its clock with
/// [`FilesystemOpenOptions::with_clock`](crate::FilesystemOpenOptions::with_clock).
#[derive(Clone, Copy)]
pub struct Clock(fn() -> DateTime<Utc>);

impl Clock {
    pub(crate) const DEFAULT: Self = Self(default_time);

    /// Makes a clock from a function that returns the present time.
    #[must_use]
    pub const fn new(now: fn() -> DateTime<Utc>) -> Self {
        Self(now)
    }

    /// Returns the present time.
    #[must_use]
    pub fn now(self) -> DateTime<Utc> {
        (self.0)()
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Clock").finish_non_exhaustive()
    }
}

/// Two clocks are equal if they have the same function.
impl PartialEq for Clock {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for Clock {}

#[cfg(feature = "std")]
fn default_time() -> DateTime<Utc> {
    fsmnt_vfs::from_system_time(std::time::SystemTime::now()).unwrap_or(DateTime::UNIX_EPOCH)
}

#[cfg(not(feature = "std"))]
const fn default_time() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH
}
