//! FUSE backend for macOS and Linux.
//!
//! Presents a [`TargetFilesystem`] as a FUSE volume via the [`fuser`] crate.
//! The volume is mounted at a regular directory path.  [`MountConfig`] decides
//! whether programs can change it.

mod errno;
mod handler;
mod inodes;
mod volume;
mod workers;

use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fsmnt_vfs::{MountConfig, TargetFilesystem};
use fuser::{BackgroundSession, MountOption};
use tracing::{debug, warn};

use self::handler::FuseFs;
use self::workers::Pool;
use crate::MountError;
use crate::changes::{FLUSH_INTERVAL, Flusher};

/// The number of termination signals that the process got. A mount ends when the
/// number grows, so one signal ends each mount of the process.
static STOP_REQUESTS: AtomicUsize = AtomicUsize::new(0);

/// How often the mount loop looks for a signal, and for the volume.
const LIVENESS_POLL: Duration = Duration::from_millis(200);

/// How long [`mount`] waits for the last requests, and how often it looks. A program can
/// keep a file open for longer than that.
const END_TIMEOUT: Duration = Duration::from_secs(10);
const END_POLL: Duration = Duration::from_millis(5);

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
///   `umount`), which [`is_over`] detects.
///
/// Either way the volume is unmounted by the time this returns.
///
/// # Errors
///
/// Returns an error if the FUSE session cannot be created (e.g. the
/// mountpoint does not exist or FUSE is unavailable) or the signal
/// handler cannot be installed.
pub(crate) fn mount(
    fs: Box<dyn TargetFilesystem>,
    mountpoint: &str,
    config: &MountConfig,
    on_mount: impl FnOnce(),
) -> Result<(), MountError> {
    let mut options = fuser::Config::default();
    options.mount_options = mount_options(config);
    // `fuser` reads requests on several threads only on Linux. Each thread gets its
    // own queue of the kernel there.
    let is_threaded = cfg!(target_os = "linux");
    if is_threaded {
        options.n_threads = Some(workers::count());
        options.clone_fd = true;
    }
    let pool = (!is_threaded)
        .then(|| Pool::new(workers::count()))
        .transpose()
        .map_err(|error| MountError::Backend(error.into()))?;

    let handler = FuseFs::new(fs, config, pool);
    let flusher = config
        .is_writable()
        .then(|| Flusher::start(handler.changes(), FLUSH_INTERVAL))
        .transpose()
        .map_err(|error| MountError::Backend(error.into()))?;
    let session = fuser::spawn_mount2(handler, mountpoint, &options)
        .map_err(|error| mount_error(mountpoint, error))?;

    on_mount();

    let requests = watch_signals().map_err(|error| MountError::Signals(error.into()))?;

    // Looking at the volume too means an unmount from outside this process ends
    // the mount, instead of leaving it blocked on a signal that never comes.
    loop {
        if STOP_REQUESTS.load(Ordering::SeqCst) != requests {
            debug!(mountpoint, "termination signal received, unmounting");
            break;
        }
        if is_over(&session, mountpoint) {
            debug!(mountpoint, "volume unmounted from outside this process");
            break;
        }
        std::thread::sleep(LIVENESS_POLL);
    }

    if session.guard.is_finished() {
        // The volume is gone. `fuser` 0.17 takes that for a volume that is still there, and its
        // drop would unmount what was at this place before. So one open file of the dead
        // session stays until the process ends.
        std::mem::forget(session);
    } else {
        let requests = unmount_session(session);
        let deadline = Instant::now() + END_TIMEOUT;
        while !requests.is_finished() {
            if Instant::now() >= deadline {
                warn!(mountpoint, "a program still uses the volume");
                break;
            }
            std::thread::sleep(END_POLL);
        }
    }
    flusher
        .map_or(Ok(()), Flusher::finish)
        .map_err(MountError::Flush)
}

/// Returns whether something else unmounted the volume.
///
/// The session ends with the volume. On Linux, this is all that it looks at: a look at the
/// mount point would use the volume for a moment, and the system refuses an unmount at that
/// moment. Nobody tested the end of a session of macFUSE, so there it looks at both.
fn is_over(session: &BackgroundSession, mountpoint: &str) -> bool {
    session.guard.is_finished() || cfg!(not(target_os = "linux")) && !is_mounted(mountpoint)
}

/// Unmounts the volume of this process.
///
/// Returns the thread that ends after the last request.
fn unmount_session(session: BackgroundSession) -> JoinHandle<io::Result<()>> {
    // The drop of the other fields unmounts the volume.
    session.guard
}

/// Handles the signals that end a process, and returns the current number of
/// them. A process has only one handler, so all of its mounts share it.
fn watch_signals() -> Result<usize, ctrlc::Error> {
    static IS_WATCHING: Mutex<bool> = Mutex::new(false);

    let mut is_watching = IS_WATCHING.lock().unwrap();
    if !*is_watching {
        ctrlc::set_handler(|| {
            STOP_REQUESTS.fetch_add(1, Ordering::SeqCst);
        })?;
        *is_watching = true;
    }
    Ok(STOP_REQUESTS.load(Ordering::SeqCst))
}

/// What the driver needs to be there, if it has a fixed place.
const DRIVER: Option<&str> = if cfg!(target_os = "linux") {
    Some("/dev/fuse")
} else if cfg!(target_os = "macos") {
    Some("/Library/Filesystems/macfuse.fs")
} else {
    None
};

/// Sorts an error of a mount.
///
/// The mount helper tells its reason only as text, so this looks at the mount
/// point and at the driver first.
fn mount_error(mountpoint: &str, error: io::Error) -> MountError {
    let invalid = |source: io::Error| MountError::InvalidMountPoint {
        mountpoint: mountpoint.to_string(),
        source: source.into(),
    };
    match std::fs::metadata(mountpoint) {
        Err(source) => return invalid(source),
        Ok(metadata) if !metadata.is_dir() => {
            return invalid(io::ErrorKind::NotADirectory.into());
        }
        Ok(_) => {}
    }
    if DRIVER.is_some_and(|driver| !Path::new(driver).exists()) {
        return MountError::DriverMissing(error.into());
    }
    match error.kind() {
        // The mount helper is not there.
        io::ErrorKind::NotFound => MountError::DriverMissing(error.into()),
        io::ErrorKind::PermissionDenied => MountError::PermissionDenied(error.into()),
        io::ErrorKind::ResourceBusy => MountError::MountPointInUse {
            mountpoint: mountpoint.to_string(),
            source: error.into(),
        },
        _ => MountError::Backend(error.into()),
    }
}

/// The options that the kernel and the mount helper get.
fn mount_options(config: &MountConfig) -> Vec<MountOption> {
    // A volume shows the owners, the rights and the devices of its source. A program in it
    // must not get the rights of its owner here, and a device must not open one of this
    // computer.
    let mut options = vec![
        MountOption::FSName(config.fsname.clone()),
        MountOption::NoSuid,
        MountOption::NoDev,
    ];
    // Only macFUSE knows these. The Linux kernel refuses a mount with an
    // option that it does not know.
    if cfg!(target_os = "macos") {
        options.extend([
            MountOption::CUSTOM("local".to_string()),
            MountOption::CUSTOM(format!("volname={}", config.volname)),
        ]);
    }
    // `DefaultPermissions` is not here. The kernel would compare the users of this computer
    // with those of the source, which can be another computer. `Volume::check_write` has the
    // rules of a volume.
    options.push(if config.is_writable() {
        MountOption::RW
    } else {
        MountOption::RO
    });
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

/// Why no helper unmounted a volume.
#[derive(Debug, thiserror::Error)]
struct HelperErrors(Vec<HelperError>);

impl std::fmt::Display for HelperErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            let separator = if index == 0 { "" } else { "; " };
            write!(f, "{separator}{error}")?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum HelperError {
    #[error("{program}: not installed")]
    NotInstalled { program: &'static str },
    #[error("{program}: {source}")]
    Start {
        program: &'static str,
        source: io::Error,
    },
    /// The helper tells its reason as text.
    #[error("{program}: {reason}")]
    Failed {
        program: &'static str,
        reason: String,
    },
}

/// Unmounts the FUSE volume at the directory `mountpoint`, from any
/// process.
///
/// Runs the platform's unmount helper (see `UNMOUNT_HELPERS`), trying the
/// next one whenever a helper is missing or fails.  A [`mount`] blocked on
/// that mountpoint returns once the volume is gone.
///
/// # Errors
///
/// Returns an error if every helper failed. The source quotes what each of them
/// reported.
pub(crate) fn unmount(mountpoint: &str) -> Result<(), MountError> {
    let mut failures = Vec::with_capacity(UNMOUNT_HELPERS.len());

    for helper in UNMOUNT_HELPERS {
        let Some((&program, args)) = helper.split_first() else {
            continue;
        };
        let result = std::process::Command::new(program)
            .args(args)
            .arg(mountpoint)
            .output();
        let failure = match result {
            Ok(output) if output.status.success() => {
                debug!(mountpoint, helper = %program, "unmounted");
                return Ok(());
            }
            Ok(output) => HelperError::Failed {
                program,
                reason: helper_failure(&output),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                HelperError::NotInstalled { program }
            }
            Err(source) => HelperError::Start { program, source },
        };
        debug!(error = %failure, "could not unmount with a helper");
        failures.push(failure);
    }

    let source = HelperErrors(failures).into();
    // The path of a volume whose process is gone gives an error, and something is
    // still mounted there.
    let is_mounted = is_mounted(mountpoint)
        || std::fs::metadata(mountpoint)
            .is_err_and(|error| error.kind() == io::ErrorKind::NotConnected);
    let mountpoint = mountpoint.to_string();
    Err(if is_mounted {
        MountError::Refused { mountpoint, source }
    } else {
        MountError::NotMounted { mountpoint, source }
    })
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
pub(crate) fn is_mounted(mountpoint: &str) -> bool {
    use std::os::unix::fs::MetadataExt;

    let path = Path::new(mountpoint);
    let Ok(mounted) = std::fs::metadata(path) else {
        return false;
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match std::fs::metadata(parent) {
        Ok(parent) => parent.dev() != mounted.dev(),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests;
