//! Shows a [`TargetFilesystem`] as a volume of the system: with FUSE on Linux
//! and macOS, and with Dokan on Windows.

#[cfg(any(unix, windows))]
mod changes;
mod error;
#[cfg(any(unix, windows))]
mod paths;
#[cfg(all(test, any(unix, windows)))]
mod paused;
#[cfg(any(unix, windows))]
mod volume;

#[cfg(windows)]
mod dokan;
#[cfg(unix)]
mod fuse;
#[cfg(not(any(unix, windows)))]
mod unsupported;

#[cfg(windows)]
use self::dokan as backend;
#[cfg(unix)]
use self::fuse as backend;
#[cfg(not(any(unix, windows)))]
use self::unsupported as backend;

use fsmnt_vfs::{MountConfig, TargetFilesystem};
use tracing::debug;

pub use error::MountError;

/// Mount a [`TargetFilesystem`] as a volume.
///
/// - `mountpoint` — directory path (Unix) or drive letter / directory
///   (Windows, e.g. `"Z:"`).
/// - `config` — the labels, the size and the access of the volume. The default
///   access is read-only.
/// - `on_mount` — called once the volume is successfully mounted and
///   accessible, *before* blocking.
///
/// Blocks until the mount ends, which happens when the process is asked to
/// stop — Ctrl+C on either platform, plus `SIGTERM`/`SIGHUP` on Unix and
/// console close, logoff, or shutdown on Windows — or when the volume is
/// unmounted from elsewhere, by [`unmount`], `fusermount -u`, or `umount`.
/// The volume is unmounted by the time the function returns.
///
/// A writable volume stores its changes (see
/// [`WritableFilesystem::sync`](fsmnt_vfs::WritableFilesystem::sync)) five seconds after
/// the first one, when a program flushes a file, and at the end of the mount.
///
/// # Errors
///
/// Returns an error if the system does not create the volume. [`MountError`] tells
/// apart a missing driver, a mount point that cannot be used or that another
/// volume uses, and a `config` that `fs` or the system cannot follow. Returns
/// [`MountError::Flush`] after the end of the mount if the last changes are not stored.
pub fn mount(
    fs: Box<dyn TargetFilesystem>,
    mountpoint: &str,
    config: &MountConfig,
    on_mount: impl FnOnce(),
) -> Result<(), MountError> {
    config.check_access(&*fs).map_err(MountError::Access)?;
    for label in [&config.fsname, &config.volname] {
        if label.contains('\0') {
            return Err(MountError::InvalidLabel(label.clone()));
        }
    }
    backend::mount(fs, mountpoint, config, || {
        debug!(
            mountpoint,
            fsname = config.fsname,
            volname = config.volname,
            access = ?config.access,
            "volume mounted"
        );
        on_mount();
    })?;
    debug!(mountpoint, "volume unmounted");
    Ok(())
}

/// Unmount the volume at `mountpoint`, from any process.
///
/// - `mountpoint` — the directory a volume was mounted on (Unix), or the
///   drive letter / directory it was mounted on (Windows).
///
/// This is how a mount started elsewhere is stopped: a [`mount`] call
/// blocked on that mountpoint returns and unmounts. On Windows it also
/// clears a directory mountpoint that a killed mount process left behind
/// as a stale reparse point, which is otherwise unusable — `ls` and
/// `rmdir` both fail on it with "no such device".
///
/// # Errors
///
/// Returns [`MountError::NotMounted`] if nothing is mounted at `mountpoint`, and
/// [`MountError::Refused`] if the system does not unmount the volume, for example
/// because a program uses it.
pub fn unmount(mountpoint: &str) -> Result<(), MountError> {
    backend::unmount(mountpoint)
}

/// Whether a volume appears to be mounted at `mountpoint`.
///
/// Best effort, and observed from outside the mounting process: on Unix
/// the mountpoint carries a different device number than its parent
/// directory, on Windows a mounted drive letter has a readable root and a
/// mounted directory carries a reparse point with a readable volume behind
/// it. A Windows directory mountpoint left stale by a killed mount process
/// answers `false`, since nothing is mounted there any more, even though it
/// still needs [`unmount`] to become reusable.
#[must_use]
pub fn is_mounted(mountpoint: &str) -> bool {
    backend::is_mounted(mountpoint)
}
