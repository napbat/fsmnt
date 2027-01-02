//! FUSE backend for macOS and Linux.
//!
//! Presents a [`TargetFilesystem`] as a FUSE volume via the [`fuser`] crate.
//! The volume is mounted at a regular directory path.  [`MountConfig`] decides
//! whether programs can change it.

mod errno;
mod handler;
mod inodes;
mod volume;

use std::time::Duration;

use fsmnt_core::{MountConfig, TargetFilesystem};
use fuser::MountOption;
use tracing::debug;

use self::handler::FuseFs;

/// How often the mount loop re-checks whether the volume is still mounted.
const LIVENESS_POLL: Duration = Duration::from_millis(200);

/// Mounts `fs` as a FUSE volume at `mountpoint`.
///
/// The volume is read-only unless `config` asks for read-write access.
///
/// Calls `on_mount` once the volume is mounted, then blocks the calling
/// thread until either
///
/// - a termination signal arrives — `SIGINT` (Ctrl+C), `SIGTERM`, or
///   `SIGHUP`, all handled through `ctrlc`'s `termination` feature — after
///   which the session is dropped, which unmounts the volume; or
/// - the volume is unmounted from elsewhere ([`unmount`], `fusermount -u`,
///   `umount`), which [`is_mounted`] detects.
///
/// Either way the volume is unmounted by the time this returns.
///
/// # Errors
///
/// Returns an error if `fs` cannot give the access that `config` asks for, the
/// FUSE session cannot be created (e.g. the
/// mountpoint does not exist or FUSE is unavailable) or the signal
/// handler cannot be installed.
pub fn mount(
    mut fs: Box<dyn TargetFilesystem>,
    mountpoint: &str,
    config: &MountConfig,
    on_mount: impl FnOnce(),
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    config.check_access(&mut *fs)?;

    let mut options = fuser::Config::default();
    options.mount_options = mount_options(config);

    let session = fuser::spawn_mount2(FuseFs::new(fs, config), mountpoint, &options)?;
    debug!(
        mountpoint,
        fsname = config.fsname,
        volname = config.volname,
        access = ?config.access,
        "volume mounted"
    );

    on_mount();

    let (tx, rx) = std::sync::mpsc::channel();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })?;

    loop {
        match rx.recv_timeout(LIVENESS_POLL) {
            // A termination signal arrived.
            Ok(()) => {
                debug!(mountpoint, "termination signal received, unmounting");
                break;
            }
            // Waking up regularly means an unmount from outside this
            // process ends the mount too, instead of leaving it blocked
            // on a signal that will never come.
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !is_mounted(mountpoint) {
                    debug!(mountpoint, "volume unmounted from outside this process");
                    break;
                }
            }
            // No signal can arrive any more; keep watching the volume.
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if !is_mounted(mountpoint) {
                    debug!(mountpoint, "volume unmounted from outside this process");
                    break;
                }
                std::thread::sleep(LIVENESS_POLL);
            }
        }
    }

    // Dropping the session unmounts the volume (and is a no-op once it has
    // been unmounted from elsewhere).
    drop(session);
    debug!(mountpoint, "volume unmounted");
    Ok(())
}

/// The options that the kernel and the mount helper get.
fn mount_options(config: &MountConfig) -> Vec<MountOption> {
    let mut options = vec![MountOption::FSName(config.fsname.clone())];
    // Only macFUSE knows these. The Linux kernel refuses a mount with an
    // option that it does not know.
    if cfg!(target_os = "macos") {
        options.extend([
            MountOption::CUSTOM("local".to_string()),
            MountOption::CUSTOM(format!("volname={}", config.volname)),
        ]);
    }
    if config.is_writable() {
        // The kernel then checks the mode bits, so a program cannot open a
        // read-only file for writes.
        options.extend([MountOption::RW, MountOption::DefaultPermissions]);
    } else {
        options.push(MountOption::RO);
    }
    options
}

/// Unmount helper commands to try in order, each run as
/// `program [args…] <mountpoint>`.
///
/// `fusermount3` is the standard Linux helper, and the one `fuser`'s own
/// pure-Rust mount uses to attach the volume in the first place, so it is
/// already a run-time requirement of this crate.  The FUSE 2 helper and
/// plain `umount` are fallbacks for hosts without it.
#[cfg(target_os = "linux")]
const UNMOUNT_HELPERS: &[&[&str]] = &[&["fusermount3", "-u"], &["fusermount", "-u"], &["umount"]];

/// Unmount helper commands to try in order, each run as
/// `program [args…] <mountpoint>`.
///
/// macOS releases a `macFUSE` volume with `umount`; `diskutil unmount` is
/// the fallback, as it can also detach a volume the Finder keeps busy.
#[cfg(target_os = "macos")]
const UNMOUNT_HELPERS: &[&[&str]] = &[&["umount"], &["diskutil", "unmount"]];

/// Unmount helper commands to try in order, each run as
/// `program [args…] <mountpoint>`.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const UNMOUNT_HELPERS: &[&[&str]] = &[&["umount"]];

/// Unmounts the FUSE volume at the directory `mountpoint`, from any
/// process.
///
/// Runs the platform's unmount helper (see `UNMOUNT_HELPERS`), trying the
/// next one whenever a helper is missing or fails.  A [`mount`] blocked on
/// that mountpoint returns once the volume is gone.
///
/// # Errors
///
/// Returns an error if every helper failed, quoting what each of them
/// reported — typically that nothing is mounted at `mountpoint`, or that
/// the volume is busy.
pub fn unmount(mountpoint: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut failures = Vec::with_capacity(UNMOUNT_HELPERS.len());

    for helper in UNMOUNT_HELPERS {
        let Some((program, args)) = helper.split_first() else {
            continue;
        };
        match std::process::Command::new(program)
            .args(args)
            .arg(mountpoint)
            .output()
        {
            Ok(output) if output.status.success() => {
                debug!(mountpoint, helper = %program, "unmounted");
                return Ok(());
            }
            Ok(output) => {
                let failure = helper_failure(&output);
                debug!(helper = %program, error = %failure, "unmount helper failed");
                failures.push(format!("{program}: {failure}"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                debug!(helper = %program, "unmount helper is not installed");
                failures.push(format!("{program}: not installed"));
            }
            Err(error) => {
                debug!(helper = %program, error = %error, "unmount helper could not be run");
                failures.push(format!("{program}: {error}"));
            }
        }
    }

    Err(format!("failed to unmount {mountpoint} ({})", failures.join("; ")).into())
}

/// Describes why an unmount helper failed, preferring its own message.
fn helper_failure(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr.trim();
    if message.is_empty() {
        output.status.to_string()
    } else {
        message.to_string()
    }
}

/// Whether a filesystem is currently mounted at `mountpoint`.
///
/// A mountpoint carries a different device number than the directory it
/// lives in exactly while something is mounted on it, which is what this
/// compares.  When the parent directory cannot be inspected the answer is
/// `true`, so a caller waiting for an unmount keeps waiting rather than
/// giving up on an unreadable path.
#[must_use]
pub fn is_mounted(mountpoint: &str) -> bool {
    use std::os::unix::fs::MetadataExt;

    let path = std::path::Path::new(mountpoint);
    let Ok(mounted) = std::fs::metadata(path) else {
        return false;
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    match std::fs::metadata(parent) {
        Ok(parent) => parent.dev() != mounted.dev(),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests;
