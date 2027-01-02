//! Unit tests for the time of each flush and for its errors.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};

use fsmnt_vfs::{FsEntry, FsMetadata};

use super::*;

const LONG: Duration = Duration::from_secs(3_600);

/// A filesystem that counts its flushes.
#[derive(Default)]
struct Counting {
    flushes: AtomicUsize,
    is_broken: AtomicBool,
    /// Tells that a flush started, and waits for the permission to end it.
    gate: Mutex<Option<(Sender<()>, Receiver<()>)>>,
}

impl TargetFilesystem for Counting {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotFound(path.to_string()))
    }

    fn try_exists(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn try_is_dir(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn try_is_file(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        Err(FsError::NotFound(path.to_string()))
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        Err(FsError::NotFound(path.to_string()))
    }
}

impl WritableFilesystem for Counting {
    fn create_directory(&self, _path: &str) -> FsResult<()> {
        Ok(())
    }

    fn sync(&self) -> FsResult<()> {
        self.flushes.fetch_add(1, Ordering::SeqCst);
        if let Some((started, end)) = self.gate.lock().unwrap().take() {
            started.send(()).expect("the test waits");
            end.recv().expect("the test goes on");
        }
        if self.is_broken.load(Ordering::SeqCst) {
            return Err(FsError::Io(ErrorKind::StorageFull.into()));
        }
        Ok(())
    }
}

fn counting() -> (Arc<Counting>, Arc<Changes>) {
    let fs = Arc::new(Counting::default());
    let changes = Changes::new(Arc::clone(&fs) as Arc<dyn TargetFilesystem>);
    (fs, changes)
}

fn change(changes: &Changes) {
    let change = changes.begin().expect("a writable volume");
    change.create_directory("directory").expect("create");
}

fn wait_until(is_true: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !is_true() {
        assert!(Instant::now() < end, "it never happened");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_change_is_stored_after_the_interval() {
    let (fs, changes) = counting();
    let interval = Duration::from_millis(60);
    let flusher = Flusher::start(Arc::clone(&changes), interval).expect("start");
    let start = Instant::now();
    for _ in 0..3 {
        change(&changes);
    }
    wait_until(|| fs.flushes.load(Ordering::SeqCst) == 1);
    assert!(start.elapsed() >= interval);

    change(&changes);
    wait_until(|| fs.flushes.load(Ordering::SeqCst) == 2);
    flusher.finish().expect("the end");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), 2, "nothing changed");
}

#[test]
fn a_flush_runs_only_for_a_change() {
    let (fs, changes) = counting();
    let flusher = Flusher::start(Arc::clone(&changes), LONG).expect("start");
    changes.sync().expect("nothing to store");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), 0);
    change(&changes);
    changes.sync().expect("store the change");
    changes.sync().expect("nothing to store");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), 1);

    // The end does not wait for the interval.
    change(&changes);
    flusher.finish().expect("store the last change");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), 2);
}

#[test]
fn the_error_of_a_flush_reaches_the_next_program_that_asks() {
    let (fs, changes) = counting();
    fs.is_broken.store(true, Ordering::SeqCst);
    let interval = Duration::from_millis(10);
    let flusher = Flusher::start(Arc::clone(&changes), interval).expect("start");
    change(&changes);
    wait_until(|| changes.state().error.is_some());
    flusher.finish().expect_err("the changes are not stored");

    // The changes stay, so a later flush stores them.
    fs.is_broken.store(false, Ordering::SeqCst);
    let before = fs.flushes.load(Ordering::SeqCst);
    changes.sync().expect("store the changes");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), before + 1);
}

#[test]
fn a_change_during_a_flush_needs_another_one() {
    let (fs, changes) = counting();
    let (started, has_started) = channel();
    let (end, may_end) = channel();
    *fs.gate.lock().unwrap() = Some((started, may_end));
    change(&changes);
    thread::scope(|scope| {
        let flush = scope.spawn(|| changes.sync());
        has_started.recv().expect("the flush starts");
        // This does not wait for the flush.
        change(&changes);
        end.send(()).expect("the flush waits");
        flush.join().expect("the flush").expect("store the change");
    });
    changes.sync().expect("store the other change");
    assert_eq!(fs.flushes.load(Ordering::SeqCst), 2);
}
