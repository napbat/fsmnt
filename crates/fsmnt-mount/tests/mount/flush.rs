//! The times at which a mount makes its changes durable.

use std::fs::File;
use std::io::{Result, Write as _};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use fsmnt_mount::MountError;
use fsmnt_vfs::MountAccess;

use crate::slow::Slow;
use crate::support::{try_mount, with_mount};

/// Writes to a file, and keeps it open.
fn write(root: &Path) -> Result<File> {
    let mut file = File::options().write(true).open(root.join("file0"))?;
    file.write_all(b"data")?;
    Ok(file)
}

#[test]
fn a_change_is_durable_after_five_seconds_a_flush_or_the_end() {
    let (fs, _) = Slow::new(Duration::ZERO);
    let flushes = fs.flushes.clone();
    let count = || flushes.count.load(Ordering::SeqCst);
    let mounted = with_mount(Box::new(fs), MountAccess::ReadWrite, |root| {
        // The system can change something at the start of a mount.
        let before = count();
        let start = Instant::now();
        let file = write(root).expect("write a file");
        while count() == before {
            assert!(start.elapsed() < Duration::from_secs(20), "no flush");
            thread::sleep(Duration::from_millis(10));
        }
        println!("a flush after {:?}", start.elapsed());
        assert!(start.elapsed() < Duration::from_secs(8));

        let (files, before) = (flushes.files.load(Ordering::SeqCst), count());
        drop(write(root).expect("write a file"));
        file.sync_all().expect("flush a file");
        assert_eq!(flushes.files.load(Ordering::SeqCst), files + 1);
        assert_eq!(count(), before, "a file does not need the others");
        #[cfg(unix)]
        let before = {
            let directory = File::open(root).expect("open the directory");
            for _ in 0..2 {
                directory.sync_all().expect("flush a directory");
                assert_eq!(count(), before + 1, "a flush stores everything");
            }
            before + 1
        };
        drop(write(root).expect("write a file"));
        before
    });
    if let Some(before) = mounted {
        assert_eq!(count(), before + 1, "the end of the mount");
    }
}

#[test]
fn an_error_of_a_flush_reaches_the_program_and_the_caller_of_the_mount() {
    let (fs, _) = Slow::new(Duration::ZERO);
    fs.flushes.fail.store(true, Ordering::SeqCst);
    let mounted = try_mount(Box::new(fs), MountAccess::ReadWrite, |root| {
        let file = write(root).expect("write a file");
        file.sync_all().expect_err("the flush fails");
    });
    if let Some(((), end)) = mounted {
        assert!(matches!(end, Err(MountError::Flush(_))), "{end:?}");
    }
}
