//! The lock that keeps programs from using an image while another one changes it.

use std::fs::{File, TryLockError};
use std::io;
use std::thread;
use std::time::{Duration, Instant};

/// How long to wait for another program. After an unmount, the program that had
/// the image can still write the last changes.
const PATIENCE: Duration = Duration::from_secs(5);
const INTERVAL: Duration = Duration::from_millis(20);

/// Locks the file until it closes, for a program that changes it.
pub(crate) fn for_changes(file: &File) -> io::Result<()> {
    wait(|| file.try_lock())
}

/// Waits until no program changes the file. Later changes are not stopped,
/// because a lock for reads could stop the program that owns the image.
pub(crate) fn wait_for_writer(file: &File) -> io::Result<()> {
    wait(|| file.try_lock_shared())?;
    match file.unlock() {
        Err(error) if error.kind() != io::ErrorKind::Unsupported => Err(error),
        _ => Ok(()),
    }
}

fn wait(lock: impl Fn() -> Result<(), TryLockError>) -> io::Result<()> {
    let start = Instant::now();
    loop {
        match lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if start.elapsed() < PATIENCE => thread::sleep(INTERVAL),
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    "another program changes the image",
                ));
            }
            // Some network filesystems have no locks.
            Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Unsupported => {
                return Ok(());
            }
            Err(TryLockError::Error(error)) => return Err(error),
        }
    }
}
