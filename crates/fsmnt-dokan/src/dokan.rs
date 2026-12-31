//! Dokan backend for Windows.
//!
//! Presents a [`TargetFilesystem`] as a Windows volume via
//! [Dokan](https://dokan-dev.github.io/).  The volume can be mounted to a
//! drive letter (e.g. `Z:`) or an empty NTFS directory.  [`MountConfig`]
//! decides whether programs can change it.

mod convert;
mod handler;
mod node;
mod status;
mod volume;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fsmnt_core::{MountConfig, TargetFilesystem};

use dokan::{FileSystemMounter, MountFlags, MountOptions};
use tracing::debug;
use widestring::{U16CStr, U16CString};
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

/// Signal flag set by the console control handler to request unmount.
static STOP: AtomicBool = AtomicBool::new(false);

/// Set by [`mount`] once the volume has been released, so the console
/// control handler can tell that teardown finished.
static UNMOUNTED: AtomicBool = AtomicBool::new(false);

/// How long the console control handler waits for [`mount`] to finish
/// unmounting on a close, logoff, or shutdown event.  Windows terminates
/// the process as soon as the handler returns for those events, and gives
/// it only about five seconds in total.
const TEARDOWN_WAIT: Duration = Duration::from_secs(4);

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
            STOP.store(true, Ordering::SeqCst);
            1 // handled
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            // For these events the process is terminated as soon as the
            // handler returns, so wait here until the volume is released.
            debug!(
                ctrl_type,
                "console shutdown event received, waiting for teardown"
            );
            STOP.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + TEARDOWN_WAIT;
            while !UNMOUNTED.load(Ordering::SeqCst) && Instant::now() < deadline {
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
/// Returns an error if `fs` cannot give the access that `config` asks for, the
/// mountpoint or volume names contain an embedded null, the Dokan driver is not installed, or the volume cannot be mounted.
pub fn mount(
    mut fs: Box<dyn TargetFilesystem>,
    mountpoint: &str,
    config: &MountConfig,
    on_mount: impl FnOnce(),
) -> Result<(), Box<dyn std::error::Error>> {
    config.check_access(&mut *fs)?;
    let wide_path = U16CString::from_str(mountpoint)?;
    if config.fsname.contains('\0') || config.volname.contains('\0') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "filesystem and volume names cannot contain null characters",
        )
        .into());
    }

    let handler = DokanFs::new(fs, config);
    let options = MountOptions {
        flags: if config.is_writable() {
            MountFlags::empty()
        } else {
            MountFlags::WRITE_PROTECT
        },
        ..Default::default()
    };

    let mounter = FileSystemMounter::new(handler, &wide_path, options);
    let file_system = mounter.mount()?;
    debug!(
        mountpoint,
        fsname = config.fsname,
        volname = config.volname,
        access = ?config.access,
        "volume mounted"
    );

    on_mount();

    STOP.store(false, Ordering::SeqCst);
    UNMOUNTED.store(false, Ordering::SeqCst);
    set_ctrl_handler(true);

    // Watch for the stop signal on a second thread, because dropping
    // `file_system` is what blocks until the volume is closed.  Waiting on
    // the drop rather than on the signal alone means another process
    // removing the mount point (see [`unmount`]) also ends the mount.
    let closed = Arc::new(AtomicBool::new(false));
    let watcher = {
        let closed = Arc::clone(&closed);
        let wide_path = wide_path.clone();
        std::thread::spawn(move || {
            while !STOP.load(Ordering::SeqCst) && !closed.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if STOP.load(Ordering::SeqCst) {
                debug!("stop requested, removing the mount point");
                let _ = dokan::unmount(&wide_path);
            }
        })
    };

    // Dokan callbacks keep running on other threads until the volume is
    // released.
    drop(file_system);
    closed.store(true, Ordering::SeqCst);
    let _ = watcher.join();

    // Leave a directory mountpoint reusable rather than dangling.
    clear_dangling_directory_mountpoint(mountpoint);
    debug!(mountpoint, "volume unmounted");
    UNMOUNTED.store(true, Ordering::SeqCst);
    set_ctrl_handler(false);
    Ok(())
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
/// Returns an error if `mountpoint` is not valid UTF-16, or if there was
/// nothing to do: the driver has no volume mounted there and the path is
/// not a mountpoint left over from one.
pub fn unmount(mountpoint: &str) -> Result<(), Box<dyn std::error::Error>> {
    let wide_path = U16CString::from_str(mountpoint)?;

    dokan::init();
    let removed = remove_mount_point(&wide_path, mountpoint);
    dokan::shutdown();
    debug!(
        mountpoint,
        removed, "asked the driver to remove the mount point"
    );

    if removed {
        // Removal is asynchronous: wait for the volume to actually go, so
        // the mountpoint below is inspected in its final state.
        let deadline = Instant::now() + UNMOUNT_RELEASE_TIMEOUT;
        while is_mounted(mountpoint) && Instant::now() < deadline {
            std::thread::sleep(RETRY_POLL);
        }
    }

    let cleared = clear_dangling_directory_mountpoint(mountpoint);
    if removed || cleared {
        return Ok(());
    }
    Err(format!("no Dokan volume is mounted at {mountpoint}").into())
}

/// Asks the driver to remove `mountpoint`, retrying briefly while a volume
/// is still mounted there.
///
/// Dokan registers a directory mountpoint a moment after the volume itself
/// becomes reachable, so a removal issued immediately after a mount can be
/// rejected once or twice before it is accepted.  A mountpoint with
/// nothing mounted on it fails straight away instead of retrying.
fn remove_mount_point(wide_path: &U16CStr, mountpoint: &str) -> bool {
    let deadline = Instant::now() + UNMOUNT_RETRY_WINDOW;
    loop {
        if dokan::unmount(wide_path) {
            return true;
        }
        if !is_mounted(mountpoint) || Instant::now() >= deadline {
            return false;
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
#[must_use]
pub fn is_mounted(mountpoint: &str) -> bool {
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
