//! A real mount with the driver of the system. Without a driver, or without the
//! right to mount, the tests check nothing.
#![cfg(any(unix, windows))]

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use fsmnt_mount::{MountError, mount, unmount};
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, MountAccess, MountConfig,
    TargetFilesystem, WritableFilesystem,
};

const FILES: usize = 8;
const STEP: u64 = 4 * 1024 * 1024;
const DELAY: Duration = Duration::from_millis(100);

/// A filesystem whose device needs 100 ms for each read.
struct Slow;

impl Slow {
    fn is_file(path: &str) -> bool {
        path.strip_prefix("file")
            .and_then(|number| number.parse::<usize>().ok())
            .is_some_and(|number| number < FILES)
    }
}

impl TargetFilesystem for Slow {
    fn writer(&mut self) -> Option<&mut dyn WritableFilesystem> {
        Some(self)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotAFile(path.to_string()))
    }

    fn read_at(&self, _path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        thread::sleep(DELAY);
        buffer.fill((offset / STEP).to_le_bytes()[0]);
        Ok(buffer.len())
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        Ok(path.is_empty() || Self::is_file(path))
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        Ok(path.is_empty())
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        Ok(Self::is_file(path))
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        if !self.try_exists(path)? {
            return Err(FsError::NotFound(path.to_string()));
        }
        Ok(FsMetadata {
            size: if path.is_empty() { 0 } else { 64 * STEP },
            is_dir: path.is_empty(),
            ..FsMetadata::default()
        })
    }

    fn read_dir(&self, _path: &str) -> FsResult<Vec<FsEntry>> {
        (0..FILES)
            .map(|index| {
                let name = format!("file{index}");
                Ok(FsEntry {
                    metadata: self.metadata(&name)?,
                    name,
                    flags: FsEntryFlags::empty(),
                    file_id: None,
                })
            })
            .collect()
    }
}

impl WritableFilesystem for Slow {}

/// Mounts the filesystem, and calls `check` with the mount point.
fn with_mount(access: MountAccess, check: impl FnOnce(&Path)) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let mountpoint = directory.path().to_str().expect("a UTF-8 path").to_string();
    let (ready, is_ready) = channel();
    let volume = thread::spawn({
        let mountpoint = mountpoint.clone();
        move || {
            let config = MountConfig::new("slow", "slow").with_access(access);
            mount(Box::new(Slow), &mountpoint, &config, || {
                ready.send(()).expect("the test waits");
            })
        }
    });
    if is_ready.recv().is_ok() {
        check(directory.path());
        unmount(&mountpoint).expect("unmount");
    }
    match volume.join().expect("the mount thread") {
        Ok(()) => {}
        Err(error @ (MountError::DriverMissing(_) | MountError::PermissionDenied(_))) => {
            eprintln!("skipped: {error}");
        }
        Err(error) => panic!("{error}"),
    }
}

/// Reads at the same time on one thread for each of `reads`, and returns the time
/// that all of them needed.
fn read_all(root: &Path, reads: &[(usize, u64)]) -> Duration {
    let mut files: Vec<_> = reads
        .iter()
        .map(|(file, step)| {
            let mut file = File::open(root.join(format!("file{file}"))).expect("open a file");
            file.seek(SeekFrom::Start(step * STEP)).expect("seek");
            file
        })
        .collect();
    let start = Instant::now();
    thread::scope(|scope| {
        for (file, (_, step)) in files.iter_mut().zip(reads) {
            scope.spawn(move || {
                let mut buffer = [0xff; 512];
                file.read_exact(&mut buffer).expect("read a file");
                assert_eq!(buffer, [step.to_le_bytes()[0]; 512]);
            });
        }
    });
    start.elapsed()
}

/// One after the other, the reads would need 800 ms.
#[test]
fn reads_run_at_the_same_time() {
    for access in [MountAccess::ReadOnly, MountAccess::ReadWrite] {
        with_mount(access, |root| {
            for is_one_file in [false, true] {
                // A virus scanner can read the same files. It can hold one attempt up,
                // and each attempt needs new bytes, which no cache has.
                let time = (0..3)
                    .map(|attempt| {
                        let start = 1 + 16 * attempt + if is_one_file { 8 } else { 0 };
                        let reads: Vec<_> = (0..FILES)
                            .zip(start..)
                            .map(|(file, step)| (if is_one_file { 0 } else { file }, step))
                            .collect();
                        read_all(root, &reads)
                    })
                    .min()
                    .expect("three attempts");
                println!("{access:?}, one file: {is_one_file}: {FILES} reads in {time:?}");
                assert!(time >= DELAY, "{time:?}");
                assert!(time < DELAY * 2, "one file: {is_one_file}: {time:?}");
            }
        });
    }
}
