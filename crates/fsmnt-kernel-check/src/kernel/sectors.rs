//! Writes to parts of sectors while another write waits for the device.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_device::{ReadAt, SectorWriter, WriteAt};
use fsmnt_parser_core::io::Result;
use spin::Mutex;

use super::console;
use super::image::{Disk, image};
use super::locks::LOCKS;

const SECTOR: u32 = 512;

/// The disk that the second request uses. The requests of the second one find none.
static SECOND: Mutex<Option<Arc<SectorWriter<Device>>>> = Mutex::new(None);
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// A device that takes only whole sectors, and runs a second request first.
struct Device(Disk);

/// Lets the second request run, as if the device needed time.
fn wait() {
    let second = SECOND.lock().take();
    if let Some(disk) = second {
        // The first request has a part of sector 1.
        disk.write_all_at(100, &[2; 10]).expect("another sector");
        disk.write_all_at(1024, &[2; 1024]).expect("whole sectors");
        disk.read_exact_at(0, &mut [0; 64]).expect("read");
        COUNT.fetch_add(1, Ordering::Relaxed);
        *SECOND.lock() = Some(disk);
    }
}

impl ReadAt for Device {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        assert!((offset | buffer.len() as u64).is_multiple_of(SECTOR.into()));
        wait();
        self.0.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

impl WriteAt for Device {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        assert!((offset | data.len() as u64).is_multiple_of(SECTOR.into()));
        wait();
        self.0.write_at(offset, data)
    }

    fn flush(&self) -> Result<()> {
        self.0.flush()
    }
}

pub(super) fn check() {
    let device = Device(Disk::new(image!("fat-empty")));
    let length = device.size().expect("size");
    let disk = SectorWriter::new(device, length, SECTOR, LOCKS).expect("geometry");
    let disk = Arc::new(disk);
    *SECOND.lock() = Some(Arc::clone(&disk));
    disk.write_all_at(600, &[1; 10])
        .expect("a part of a sector");
    *SECOND.lock() = None;

    let mut found = [0; 10];
    for (offset, value) in [(600, 1), (100, 2), (1024, 2), (2038, 2)] {
        disk.read_exact_at(offset, &mut found).expect("read");
        assert_eq!(found, [value; 10], "at {offset}");
    }
    let count = COUNT.load(Ordering::Relaxed);
    console::print(format_args!(
        "parts of sectors\n  {count} requests during another one\n"
    ));
    // One during the read of the sector, and one during its write.
    assert_eq!(count, 2);
}
