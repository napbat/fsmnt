//! Dokan backend for Windows.
//!
//! Presents a [`TargetFilesystem`] as a Windows volume via
//! [Dokan](https://dokan-dev.github.io/).  The volume can be mounted to a
//! drive letter (e.g. `Z:`) or an empty NTFS directory.  [`MountConfig`]
//! decides whether programs can change it.

mod cache;
mod convert;
mod handler;
mod node;
mod status;
mod volume;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fsmnt_vfs::{MountConfig, TargetFilesystem};

use dokan::{MountFlags, MountOptions, RequestError};
use tracing::{debug, warn};
use windows_sys::Win32::{
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY as RAW_FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT as RAW_FILE_ATTRIBUTE_REPARSE_POINT,
    },
    System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    },
};

use self::volume::DokanFs;
use crate::MountError;
use crate::changes::{FLUSH_INTERVAL, Flusher};

/// The number of requests to stop that the console control handler got. A mount
/// ends when the number grows, so one request ends each mount of the process.
static STOP_REQUESTS: AtomicUsize = AtomicUsize::new(0);

/// The number of volumes that [`mount`] did not release yet, so the console
/// control handler can tell that teardown finished.
static MOUNTED: AtomicUsize = AtomicUsize::new(0);

/// How long the console control handler waits for [`mount`] to finish
/// unmounting on a close, logoff, or shutdown event.  Windows terminates
/// the process as soon as the handler returns for those events, and gives
/// it only about five seconds in total.
const TEARDOWN_WAIT: Duration = Duration::from_secs(4);

/// How long [`mount`] waits until programs reach a new volume, and how often it
/// looks.
const REACHABLE_TIMEOUT: Duration = Duration::from_secs(5);
const REACHABLE_POLL: Duration = Duration::from_millis(5);

/// How often [`mount`] looks for a request to stop.
const STOP_POLL: Duration = Duration::from_millis(100);

/// How long [`unmount`] waits for the driver to release a mount point
/// after accepting the request.
const UNMOUNT_RELEASE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long [`unmount`] keeps re-asking the driver to remove a mount point
/// that is still mounted (see [`remove_mount_point`]).
const UNMOUNT_RETRY_WINDOW: Duration = Duration::from_secs(5);

/// Gap between the unmount retries and release checks above.
const RETRY_POLL: Duration = Duration::from_millis(100);

/// File attributes of a directory mountpoint.  These raw bits are what
/// identifies one: the mount-point reparse tag makes `FileType::is_dir`
/// report a symlink rather than the directory it is.
const MOUNTPOINT_ATTRIBUTES: u32 = RAW_FILE_ATTRIBUTE_DIRECTORY | RAW_FILE_ATTRIBUTE_REPARSE_POINT;

/// Console control handler: request a clean unmount on Ctrl+C, Ctrl+Break,
/// console close, logoff, or system shutdown.
///
/// `taskkill /F` is `TerminateProcess`, which no handler — here or anywhere
/// else — can intercept.  The Dokan driver still drops the volume when the
/// process dies, but a directory mountpoint can be left behind as a stale
/// reparse point; [`unmount`] clears that.
extern "system" fn ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            // The process keeps running, so the mount loop gets to unmount
            // and return on its own.
            debug!(ctrl_type, "console interrupt received, requesting unmount");
            STOP_REQUESTS.fetch_add(1, Ordering::SeqCst);
            1 // handled
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            // For these events the process is terminated as soon as the
            // handler returns, so wait here until the volume is released.
            debug!(
                ctrl_type,
                "console shutdown event received, waiting for teardown"
            );
            STOP_REQUESTS.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + TEARDOWN_WAIT;
            while MOUNTED.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            1 // handled
        }
        _ => 0,
    }
}

/// Adds [`ctrl_handler`] to the console control handlers of this process, or
/// removes it.
#[expect(unsafe_code, reason = "`SetConsoleCtrlHandler` is a raw Win32 call")]
fn set_ctrl_handler(add: bool) {
    // SAFETY: `ctrl_handler` is a function with the signature that Windows
    // expects. It is valid for the life of the process, and it uses only
    // atomics and thread-safe calls, so Windows can run it on any thread.
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_handler), i32::from(add));
    }
}

/// Mounts `fs` as a Dokan volume at `mountpoint`.
///
/// The volume is read-only unless `config` asks for read-write access.
///
/// Calls `on_mount` once the volume is successfully mounted, then blocks
/// the calling thread until Ctrl+C — or until another process removes the
/// mount point, which is what [`unmount`] does.  Uses a Windows console
/// control handler directly (instead of `ctrlc`) because Dokan installs
/// its own handler that can conflict.
///
/// The volume is always unmounted before this returns, and a directory
/// mountpoint is left as an ordinary directory rather than a dangling
/// reparse point.
///
/// # Errors
///
/// Returns an error if the Dokan driver is not installed, or the volume cannot be
/// mounted.
pub(crate) fn mount(
    fs: Box<dyn TargetFilesystem>,
    mountpoint: &str,
    config: &MountConfig,
    on_mount: impl FnOnce(),
) -> Result<(), MountError> {
    let handler = DokanFs::new(fs, config);
    let flusher = config
        .is_writable()
        .then(|| Flusher::start(handler.changes(), FLUSH_INTERVAL))
        .transpose()
        .map_err(|error| MountError::Backend(error.into()))?;
    // Dokany has one thread for each processor, but at least 2 and at most 16, and a request
    // keeps its thread while it waits for the source. `ALLOW_IPC_BATCHING` promises more
    // threads, but Dokany 2.3.1 then loses requests until they time out.
    let flags = if config.is_writable() {
        MountFlags::empty()
    } else {
        MountFlags::WRITE_PROTECT
    };
    let volume = MountOptions::new()
        .flags(flags)
        .mount(handler, mountpoint)
        .map_err(|error| mount_error(mountpoint, error))?;
    wait_until_reachable(mountpoint);

    on_mount();

    let requests = STOP_REQUESTS.load(Ordering::SeqCst);
    MOUNTED.fetch_add(1, Ordering::SeqCst);
    set_ctrl_handler(true);

    // Wait on the volume and not on the signal alone, because another process
    // can also remove the mount point (see [`unmount`]).
    while !volume.wait_timeout(STOP_POLL) {
        if STOP_REQUESTS.load(Ordering::SeqCst) != requests {
            debug!("stop requested");
            break;
        }
    }
    // This waits for the running callbacks.
    volume.unmount();

    // Leave a directory mountpoint reusable rather than dangling.
    clear_dangling_directory_mountpoint(mountpoint);
    // The process can end as soon as the volume does not count any more.
    let stored = flusher.map_or(Ok(()), Flusher::finish);
    MOUNTED.fetch_sub(1, Ordering::SeqCst);
    set_ctrl_handler(false);
    stored.map_err(MountError::Flush)
}

/// Waits until programs reach the volume.
///
/// Dokany returns from a mount some milliseconds before that. In between, an open
/// of a file gives a handle to something else, and each read of it fails.
fn wait_until_reachable(mountpoint: &str) {
    let deadline = Instant::now() + REACHABLE_TIMEOUT;
    while !is_mounted(mountpoint) {
        if Instant::now() >= deadline {
            warn!(
                mountpoint,
                "the volume is mounted, but Windows does not reach it"
            );
            return;
        }
        std::thread::sleep(REACHABLE_POLL);
    }
}

/// Sorts an error of Dokany.
fn mount_error(mountpoint: &str, error: dokan::MountError) -> MountError {
    use dokan::MountError as Dokan;

    let source = error.into();
    let mountpoint = mountpoint.to_string();
    let is_missing_directory =
        drive_letter_root(&mountpoint).is_none() && !Path::new(&mountpoint).is_dir();
    match error {
        Dokan::DriveLetter | Dokan::MountPoint => {
            MountError::InvalidMountPoint { mountpoint, source }
        }
        // Dokany has one code for both.
        Dokan::Mount if is_missing_directory => {
            MountError::InvalidMountPoint { mountpoint, source }
        }
        Dokan::Mount => MountError::MountPointInUse { mountpoint, source },
        Dokan::DriverInstall => MountError::DriverMissing(source),
        Dokan::Version => MountError::DriverVersion(source),
        _ => MountError::Backend(source),
    }
}

/// Unmounts the Dokan volume at `mountpoint`, from any process.
///
/// `mountpoint` is a drive letter (e.g. `"Z:"`) or the directory the volume
/// was mounted on.  This removes the mount point the same way `dokanctl /u`
/// does, which stops a running [`mount`] — its call returns — and then
/// waits for the driver to release the volume.  A directory mountpoint is
/// restored to an ordinary empty directory afterwards, including one left
/// dangling by a mount process that was killed.
///
/// # Errors
///
/// Returns an error if the driver keeps the volume, or if there was nothing to do:
/// the driver has no volume mounted there and the path is not a mountpoint left
/// over from one.
pub(crate) fn unmount(mountpoint: &str) -> Result<(), MountError> {
    let removed = remove_mount_point(mountpoint);
    debug!(
        mountpoint,
        ?removed,
        "asked the driver to remove the mount point"
    );

    if removed.is_ok() {
        // Removal is asynchronous: wait for the volume to actually go, so
        // the mountpoint below is inspected in its final state.
        let deadline = Instant::now() + UNMOUNT_RELEASE_TIMEOUT;
        while is_mounted(mountpoint) && Instant::now() < deadline {
            std::thread::sleep(RETRY_POLL);
        }
    }

    let cleared = clear_dangling_directory_mountpoint(mountpoint);
    match removed {
        Err(error) if !cleared => {
            let source = error.into();
            let is_mounted = is_mounted(mountpoint);
            let mountpoint = mountpoint.to_string();
            Err(if is_mounted {
                MountError::Refused { mountpoint, source }
            } else {
                MountError::NotMounted { mountpoint, source }
            })
        }
        _ => Ok(()),
    }
}

/// Asks the driver to remove `mountpoint`, retrying briefly while a volume
/// is still mounted there.
///
/// Dokan registers a directory mountpoint a moment after the volume itself
/// becomes reachable, so a removal issued immediately after a mount can be
/// rejected once or twice before it is accepted.  A mountpoint with
/// nothing mounted on it fails straight away instead of retrying.
fn remove_mount_point(mountpoint: &str) -> Result<(), RequestError> {
    let deadline = Instant::now() + UNMOUNT_RETRY_WINDOW;
    loop {
        let result = dokan::unmount(mountpoint);
        if result.is_ok() || !is_mounted(mountpoint) || Instant::now() >= deadline {
            return result;
        }
        std::thread::sleep(RETRY_POLL);
    }
}

/// Restores a directory mountpoint that no longer has a volume behind it,
/// reporting whether it cleaned anything up.
///
/// Dokan attaches a reparse point to a directory it mounts on and can
/// leave it behind — always when the mount process was killed, and on some
/// releases even after an orderly unmount.  What remains dangles: every
/// access to the directory fails with "a device which does not exist was
/// specified", so nothing can use the path again.  Removing the dangling
/// reparse point (which never touches the filesystem that was mounted
/// there) and recreating the directory empty makes the mountpoint usable
/// once more.
///
/// Does nothing unless the path really is an unreadable reparse point, so
/// a live mountpoint or an ordinary directory is left exactly as it is.
fn clear_dangling_directory_mountpoint(mountpoint: &str) -> bool {
    use std::os::windows::fs::MetadataExt;

    if drive_letter_root(mountpoint).is_some() {
        return false;
    }
    let dangling = std::fs::symlink_metadata(mountpoint)
        .is_ok_and(|meta| meta.file_attributes() & MOUNTPOINT_ATTRIBUTES == MOUNTPOINT_ATTRIBUTES)
        && std::fs::read_dir(mountpoint).is_err();
    if !dangling {
        return false;
    }
    debug!(mountpoint, "clearing a stale directory mountpoint");
    if std::fs::remove_dir(mountpoint).is_err() {
        debug!(mountpoint, "the stale mountpoint could not be removed");
        return false;
    }
    let _ = std::fs::create_dir(mountpoint);
    true
}

/// Whether a Dokan volume is mounted at `mountpoint` and usable.
///
/// For a drive-letter mountpoint (`"Z:"`) this is whether the volume root
/// can be opened.  A directory mountpoint has to carry both the reparse
/// point Dokan attaches to it and a readable volume behind that reparse
/// point: a mount process killed with `taskkill /F` leaves the reparse
/// point in place but nothing behind it, and such a stale mountpoint
/// answers `false` here until [`unmount`] clears it.
pub(crate) fn is_mounted(mountpoint: &str) -> bool {
    use std::os::windows::fs::MetadataExt;

    if let Some(root) = drive_letter_root(mountpoint) {
        return std::fs::metadata(root).is_ok();
    }
    // `symlink_metadata` reports the directory itself, `metadata` follows
    // the reparse point into the mounted volume.
    std::fs::symlink_metadata(mountpoint)
        .is_ok_and(|meta| meta.file_attributes() & RAW_FILE_ATTRIBUTE_REPARSE_POINT != 0)
        && std::fs::metadata(mountpoint).is_ok()
}

/// The volume root (`Z:\`) of a drive-letter mountpoint, or `None` when
/// `mountpoint` is a directory path.
fn drive_letter_root(mountpoint: &str) -> Option<String> {
    let mut chars = mountpoint.trim_end_matches(['\\', '/']).chars();
    let letter = chars.next()?;
    if !letter.is_ascii_alphabetic() || chars.next()? != ':' || chars.next().is_some() {
        return None;
    }
    Some(format!("{letter}:\\"))
}

#[cfg(test)]
mod tests;
