//! A filesystem for tests that holds one request while another one runs.

use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use fsmnt_vfs::{
    DirFilesystem, FsEntry, FsMetadata, FsResult, OpenedFile, OpenedTarget, TargetFilesystem,
    WritableFilesystem,
};

/// How long the held request waits for the other one. In the right order, the other one
/// waits too, so a test needs this time.
const PAUSE: Duration = Duration::from_millis(150);

/// A host directory that can hold a request at some points.
pub(crate) struct Paused {
    directory: DirFilesystem,
    gate: Gate,
}

/// Holds the next request that comes to a [`Point`].
#[derive(Clone, Default)]
pub(crate) struct Gate(Arc<Mutex<Option<Pause>>>);

/// Where a request can stop.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// The filesystem returned the metadata of a path.
    HasMetadata,
    /// The filesystem is about to open a file.
    Opens,
    /// The filesystem is about to write.
    Writes,
}

struct Pause {
    point: Point,
    is_held: Sender<()>,
    other_is_done: Receiver<()>,
}

impl Gate {
    fn pass(&self, point: Point) {
        let pause = self.0.lock().unwrap().take_if(|pause| pause.point == point);
        if let Some(pause) = pause {
            pause.is_held.send(()).expect("the test waits");
            // The time is over if the other request waits for this one.
            let _ = pause.other_is_done.recv_timeout(PAUSE);
        }
    }

    /// Runs `second` while `first` is at `point`, and returns both results.
    pub(crate) fn overlap<A: Send, B: Send>(
        &self,
        point: Point,
        first: impl FnOnce() -> A + Send,
        second: impl FnOnce() -> B,
    ) -> (A, B) {
        let (is_held, held) = channel();
        let (done, other_is_done) = channel();
        *self.0.lock().unwrap() = Some(Pause {
            point,
            is_held,
            other_is_done,
        });
        thread::scope(|scope| {
            let first = scope.spawn(first);
            held.recv().expect("the first request comes to the point");
            let second = second();
            let _ = done.send(());
            (first.join().expect("the first request"), second)
        })
    }
}

impl Paused {
    pub(crate) fn new(root: &Path) -> (Self, Gate) {
        let gate = Gate::default();
        let fs = Self {
            directory: DirFilesystem::new_writable(root),
            gate: gate.clone(),
        };
        (fs, gate)
    }

    fn changes(&self) -> &dyn WritableFilesystem {
        self.directory.writer().expect("a writable directory")
    }
}

impl TargetFilesystem for Paused {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        self.gate.pass(Point::Opens);
        self.directory.open(path)
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.directory.read_open_file(file, offset, buffer)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        self.directory.read(path)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.directory.try_exists(path)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.directory.try_is_dir(path)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.directory.try_is_file(path)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        let metadata = self.directory.metadata(path);
        self.gate.pass(Point::HasMetadata);
        metadata
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.directory.read_dir(path)
    }
}

impl WritableFilesystem for Paused {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        self.gate.pass(Point::Opens);
        self.changes().open_writable(path)
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        self.changes().create_file(path)
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.gate.pass(Point::Writes);
        self.changes().write_open_file(file, offset, data)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        self.changes().set_open_file_size(file, size)
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.changes().create_directory(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.changes().remove_file(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.changes().rename(from, to, replace)
    }
}
