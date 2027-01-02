//! Requests to a slow device.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Result, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fsmnt_parser_core::io::{ReadAt, WriteAt};
use fsmnt_testkit::{BlockingSource, Gate};
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, MountAccess, OpenedFile,
    TargetFilesystem, WritableFilesystem,
};

use crate::support::with_mount;

const FILES: u64 = 8;
const STEP: u64 = 4 * 1024 * 1024;
const FILE_SIZE: u64 = 64 * STEP;
const DELAY: Duration = Duration::from_millis(100);

/// A filesystem whose device needs some time for each read and for each write.
pub(crate) struct Slow {
    delay: Duration,
    /// The files, one after the other.
    device: BlockingSource<Device>,
    pub(crate) flushes: Arc<Flushes>,
}

/// The calls of [`WritableFilesystem::sync`].
#[derive(Default)]
pub(crate) struct Flushes {
    /// The calls of [`WritableFilesystem::sync_open_file`].
    pub(crate) files: AtomicUsize,
    pub(crate) count: AtomicUsize,
    /// Whether they fail.
    pub(crate) fail: AtomicBool,
}

/// Returns the number of a step as the content, and ignores each write.
struct Device;

impl ReadAt for Device {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        buffer.fill((offset % FILE_SIZE / STEP).to_le_bytes()[0]);
        Ok(buffer.len())
    }

    fn size(&self) -> Result<u64> {
        Ok(FILES * FILE_SIZE)
    }
}

impl WriteAt for Device {
    fn write_at(&self, _offset: u64, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

impl Slow {
    pub(crate) fn new(delay: Duration) -> (Self, Gate) {
        let (device, gate) = BlockingSource::new(Device);
        let slow = Self {
            delay,
            device,
            flushes: Arc::default(),
        };
        (slow, gate)
    }

    fn number(path: &str) -> Option<u64> {
        let number = path.strip_prefix("file")?.parse().ok()?;
        (number < FILES).then_some(number)
    }

    /// The place of a byte on the device.
    fn place(path: &str, offset: u64) -> FsResult<u64> {
        let number = Self::number(path).ok_or_else(|| FsError::NotAFile(path.to_string()))?;
        Ok(number * FILE_SIZE + offset)
    }
}

impl TargetFilesystem for Slow {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotAFile(path.to_string()))
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let place = Self::place(path, offset)?;
        thread::sleep(self.delay);
        self.device.read_at(place, buffer).map_err(FsError::Io)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        Ok(path.is_empty() || Self::number(path).is_some())
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        Ok(path.is_empty())
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        Ok(Self::number(path).is_some())
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        if !self.try_exists(path)? {
            return Err(FsError::NotFound(path.to_string()));
        }
        Ok(FsMetadata {
            size: if path.is_empty() { 0 } else { FILE_SIZE },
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

impl WritableFilesystem for Slow {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        self.open(path)?.into_file()
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        let place = Self::place(file.path(), offset)?;
        thread::sleep(self.delay);
        self.device.write_at(place, data).map_err(FsError::Io)
    }

    fn sync_open_file(&self, _file: &OpenedFile) -> FsResult<()> {
        self.flushes.files.fetch_add(1, Ordering::SeqCst);
        if self.flushes.fail.load(Ordering::SeqCst) {
            return Err(FsError::NoSpace);
        }
        Ok(())
    }

    fn sync(&self) -> FsResult<()> {
        self.flushes.count.fetch_add(1, Ordering::SeqCst);
        if self.flushes.fail.load(Ordering::SeqCst) {
            return Err(FsError::NoSpace);
        }
        Ok(())
    }
}

/// Opens a file, and moves to the start of a step.
fn open(root: &Path, file: u64, step: u64, options: &OpenOptions) -> File {
    let mut file = options
        .open(root.join(format!("file{file}")))
        .expect("open a file");
    file.seek(SeekFrom::Start(step * STEP)).expect("seek");
    file
}

/// Opens one file for each of `places`, and runs `request` for all of them at the same
/// time. Returns the time that all of them needed.
fn run(
    root: &Path,
    places: &[(u64, u64)],
    options: &OpenOptions,
    request: impl Fn(&mut File, u64) + Sync,
) -> Duration {
    let mut files: Vec<_> = places
        .iter()
        .map(|&(file, step)| open(root, file, step, options))
        .collect();
    let start = Instant::now();
    thread::scope(|scope| {
        for (file, &(_, step)) in files.iter_mut().zip(places) {
            let request = &request;
            scope.spawn(move || request(file, step));
        }
    });
    start.elapsed()
}

/// Checks that requests to different files or to one file run at the same time. One after
/// the other, they would need 800 ms.
fn check(name: &str, is_one_file: bool, run: impl Fn(&[(u64, u64)]) -> Duration) {
    // A virus scanner can read the same files. It can hold one attempt up, and each
    // attempt needs new bytes, which no cache has.
    let time = (0..3)
        .map(|attempt| {
            let start = 1 + 16 * attempt + if is_one_file { 8 } else { 0 };
            let places: Vec<_> = (0..FILES)
                .map(|index| (if is_one_file { 0 } else { index }, start + index))
                .collect();
            run(&places)
        })
        .min()
        .expect("three attempts");
    println!("one file: {is_one_file}: {FILES} {name} in {time:?}");
    assert!(time >= DELAY, "{time:?}");
    assert!(time < DELAY * 2, "one file: {is_one_file}: {time:?}");
}

/// Returns whether the system can write one file at several places at the same time.
///
/// Linux can since 6.9.
fn has_parallel_writes() -> bool {
    if cfg!(not(target_os = "linux")) {
        return true;
    }
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").expect("the release");
    let mut numbers = release
        .split(['.', '-'])
        .map(|number| number.parse::<u32>().expect("a number"));
    (numbers.next(), numbers.next()) >= (Some(6), Some(9))
}

/// Returns the options to do that. Linux needs a file that bypasses its cache.
fn parallel_writes() -> OpenOptions {
    let mut options = File::options();
    options.write(true);
    #[cfg(target_os = "linux")]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_DIRECT);
    options
}

#[test]
fn reads_run_at_the_same_time() {
    for access in [MountAccess::ReadOnly, MountAccess::ReadWrite] {
        with_mount(Box::new(Slow::new(DELAY).0), access, |root| {
            for is_one_file in [false, true] {
                check("reads", is_one_file, |places| {
                    run(root, places, File::options().read(true), |file, step| {
                        let mut buffer = [0xff; 512];
                        file.read_exact(&mut buffer).expect("read a file");
                        assert_eq!(buffer, [step.to_le_bytes()[0]; 512]);
                    })
                });
            }
        });
    }
}

#[test]
fn writes_run_at_the_same_time() {
    for (is_one_file, options) in [
        (false, File::options().write(true).clone()),
        (true, parallel_writes()),
    ] {
        if is_one_file && !has_parallel_writes() {
            eprintln!("skipped: the kernel runs the writes to one file one after the other");
            continue;
        }
        with_mount(
            Box::new(Slow::new(DELAY).0),
            MountAccess::ReadWrite,
            |root| {
                check("writes", is_one_file, |places| {
                    run(root, places, &options, |file, _| {
                        file.write_all(&[1; 512]).expect("write a file");
                    })
                });
            },
        );
    }
}

#[test]
fn other_requests_finish_during_a_write() {
    let (fs, gate) = Slow::new(Duration::ZERO);
    with_mount(Box::new(fs), MountAccess::ReadWrite, |root| {
        let write = |file, step| {
            let mut file = open(root, file, step, File::options().write(true));
            file.write_all(&[1; 512]).expect("write a file");
        };
        let read = |file: &mut File, step| {
            let mut byte = [0xff];
            file.read_exact(&mut byte).expect("read a file");
            assert_eq!(u64::from(byte[0]), step);
        };
        // The Linux kernel opens a file only between the writes to it that use its cache.
        let mut same = open(root, 0, 3, File::options().read(true));
        gate.finishes_during(
            STEP..2 * STEP,
            || write(0, 1),
            || {
                assert_eq!(root.read_dir().expect("list the root").count(), 8);
                read(&mut same, 3);
                read(&mut open(root, 1, 3, File::options().read(true)), 3);
                let metadata = root.join("file0").metadata().expect("read the metadata");
                assert_eq!(metadata.len(), FILE_SIZE);
                write(1, 2);
            },
        );
    });
}
