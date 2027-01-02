//! A second request while the content of a file is on its way to the device.
//!
//! As in [`requests`](super::requests), but the first request writes. The second one
//! changes other files and reads the same one. So the first one must hold no lock of
//! the metadata, and share the one of its file.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;

use fsmnt_device::{DetectedBootSector, ReadAt, WriteAt};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_parser_core::io::Result;
use fsmnt_vfs::{OpenedFile, TargetFilesystem, WritableFilesystem};
use spin::Mutex;

use super::console;
use super::image::Disk;
use super::locks::LOCKS;

/// Each piece of the first file starts with this, so the source knows its content.
const FIRST: &[u8; 16] = b"the first file.\n";
const SECOND: &[u8; 16] = b"the second file\n";
/// The times that each text is in a write. It fills several clusters.
const TIMES: usize = 256;
const LENGTH: usize = TIMES * FIRST.len();

/// The next request that runs during a write of the first file.
static NEXT: Mutex<Option<Next>> = Mutex::new(None);

struct Next {
    volume: Arc<dyn TargetFilesystem>,
    first: Arc<OpenedFile>,
    second: OpenedFile,
    /// How often it ran.
    count: usize,
}

struct Source(Disk);

impl ReadAt for Source {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.0.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

impl WriteAt for Source {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        if data.starts_with(FIRST) {
            let next = NEXT.lock().take();
            if let Some(mut next) = next {
                next.run();
                *NEXT.lock() = Some(next);
            }
        }
        self.0.write_at(offset, data)
    }

    fn flush(&self) -> Result<()> {
        self.0.flush()
    }
}

impl Next {
    fn run(&mut self) {
        let writer = writer(&*self.volume);
        // This one also needs new space.
        let offset = self.count * LENGTH;
        write(writer, &self.second, offset, &SECOND.repeat(TIMES));
        let created = writer.create_file("/created.txt").expect("create");
        drop(created);
        writer.remove_file("/created.txt").expect("remove");
        // The first write is complete.
        read(&*self.volume, &self.first, 0, FIRST);
        self.count += 1;
    }
}

pub(super) fn check(registry: &DriverRegistry, format: DetectedBootSector, disk: &Disk) {
    let options = FilesystemOpenOptions::new()
        .with_locks(LOCKS)
        .with_unproven_writes(true);
    let device = Box::new(Source(disk.clone()));
    let volume = registry.open_writable(device, format, &options);
    let volume: Arc<dyn TargetFilesystem> = volume.expect("open for changes").into();
    let writer = writer(&*volume);
    let first = Arc::new(writer.create_file("/first.txt").expect("create"));
    let second = writer.create_file("/second.txt").expect("create");
    let content = FIRST.repeat(TIMES);
    write(writer, &first, 0, &content);

    *NEXT.lock() = Some(Next {
        volume: Arc::clone(&volume),
        first: Arc::clone(&first),
        second,
        count: 0,
    });
    // The first one changes the same bytes, and the second one needs new space.
    for offset in [0, LENGTH] {
        write(writer, &first, offset, &content);
    }
    let next = NEXT.lock().take().expect("the second request");
    console::print(format_args!(
        "  {} requests during a write of data\n",
        next.count
    ));
    assert!(next.count >= 2, "a write did not reach the source");

    read(&*volume, &first, LENGTH, FIRST);
    for index in 0..next.count {
        read(&*volume, &next.second, index * LENGTH, SECOND);
    }
    drop((first, next));
    for path in ["/first.txt", "/second.txt"] {
        writer.remove_file(path).expect("remove");
    }
}

fn writer(volume: &dyn TargetFilesystem) -> &dyn WritableFilesystem {
    volume.writer().expect("the volume can change")
}

fn write(writer: &dyn WritableFilesystem, file: &OpenedFile, offset: usize, data: &[u8]) {
    let count = writer
        .write_open_file(file, offset as u64, data)
        .expect("write");
    assert_eq!(count, data.len());
}

/// Checks that `file` has `text` [`TIMES`] times at `offset`.
fn read(volume: &dyn TargetFilesystem, file: &OpenedFile, offset: usize, text: &[u8; 16]) {
    let mut buffer = vec![0; LENGTH];
    let count = volume
        .read_open_file(file, offset as u64, &mut buffer)
        .expect("read");
    assert_eq!(count, LENGTH);
    assert!(buffer == text.repeat(TIMES), "wrong content at {offset}");
}
