//! The mounts and the volumes that the tests use.

use std::path::Path;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use fsmnt_drivers::WritableFatFilesystem;
use fsmnt_mount::{MountError, mount, unmount};
use fsmnt_testkit::SharedImage;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_vfs::{DirFilesystem, MountAccess, MountConfig, TargetFilesystem};

/// Mounts `fs`, and calls `check` with the mount point.
///
/// Returns the result of `check` after the end of the mount, or `None` if the system
/// cannot mount.
pub(crate) fn with_mount<R>(
    fs: Box<dyn TargetFilesystem>,
    access: MountAccess,
    check: impl FnOnce(&Path) -> R,
) -> Option<R> {
    let (result, end) = try_mount(fs, access, check)?;
    end.unwrap_or_else(|error| panic!("{error}"));
    Some(result)
}

/// Does the same as [`with_mount`], and returns also how the mount ended.
pub(crate) fn try_mount<R>(
    fs: Box<dyn TargetFilesystem>,
    access: MountAccess,
    check: impl FnOnce(&Path) -> R,
) -> Option<(R, Result<(), MountError>)> {
    let directory = tempfile::tempdir().expect("temporary directory");
    let mountpoint = directory.path().to_str().expect("a UTF-8 path").to_string();
    let (ready, is_ready) = channel();
    let volume = thread::spawn({
        let mountpoint = mountpoint.clone();
        move || {
            let config = MountConfig::new("test", "test").with_access(access);
            mount(fs, &mountpoint, &config, || {
                ready.send(()).expect("the test waits");
            })
        }
    });
    let result = is_ready.recv().is_ok().then(|| {
        // A mount that stays would block its directory, also after a failed check.
        let _unmount = Unmount(&mountpoint);
        check(directory.path())
    });
    let end = volume.join().expect("the mount thread");
    let Some(result) = result else {
        match end {
            Err(error @ (MountError::DriverMissing(_) | MountError::PermissionDenied(_))) => {
                eprintln!("skipped: {error}");
                return None;
            }
            end => panic!("there was no volume: {end:?}"),
        }
    };
    Some((result, end))
}

struct Unmount<'a>(&'a str);

impl Drop for Unmount<'_> {
    fn drop(&mut self) {
        let mut result = unmount(self.0);
        // `cargo test` runs the tests as threads of one process. A thread that starts a
        // program copies the open files of the others for a moment, and the system then
        // refuses an unmount. Nextest has a process for each test, so a refusal there is a
        // defect of the mount.
        let start = Instant::now();
        while matches!(result, Err(MountError::Refused { .. }))
            && std::env::var_os("NEXTEST").is_none()
            && start.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(10));
            result = unmount(self.0);
        }
        if !thread::panicking() {
            result.expect("unmount");
        }
    }
}

/// Mounts a host directory and an empty FAT volume for writes, one after the other.
///
/// `check` gets the mount point. After the end of the mount, `compare` gets its result and
/// the content that the source has then.
pub(crate) fn on_writable_volumes<R>(
    check: impl Fn(&Path) -> R,
    compare: impl Fn(R, &dyn TargetFilesystem),
) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    println!("a host directory");
    if let Some(result) = with_mount(Box::new(fs), MountAccess::ReadWrite, &check) {
        compare(result, &DirFilesystem::new(directory.path()));
    }

    let image = EmptyFat {
        bits: 32,
        sector_size: 512,
        sectors_per_cluster: 2,
        clusters: 70_000,
        root_entries: 0,
    };
    let image = SharedImage::new(image.build());
    let fs = WritableFatFilesystem::new(image.clone()).expect("open the image for writes");
    println!("a FAT volume");
    if let Some(result) = with_mount(Box::new(fs), MountAccess::ReadWrite, &check) {
        let fs = WritableFatFilesystem::new(image).expect("open the image again");
        // The volume has a notice if the mount did not end its changes.
        assert_eq!(fs.notices(), [""; 0]);
        compare(result, &fs);
    }
}
