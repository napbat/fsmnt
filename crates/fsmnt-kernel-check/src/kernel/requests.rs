//! Two requests at the same time, without threads.
//!
//! Each read of the source first runs a second request on the same volume and the same
//! open file, as if another thread got the processor while the device works. If the
//! first request holds a lock that the second one needs, the kernel stops here.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;

use fsmnt_device::ReadAt;
use fsmnt_parser_core::io::Result;
use fsmnt_vfs::{OpenedFile, TargetFilesystem};
use spin::Mutex;

use super::console;
use super::volumes::Case;

/// The next request that runs during a read.
static SECOND: Mutex<Option<Second>> = Mutex::new(None);

struct Second {
    case: &'static Case,
    volume: Arc<dyn TargetFilesystem>,
    file: Arc<OpenedFile>,
    /// How often it ran.
    count: usize,
}

/// A source whose reads let the second request run.
pub(super) struct Source<S>(pub(super) S);

impl<S: ReadAt> ReadAt for Source<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        // The reads of the second request find no other one.
        let second = SECOND.lock().take();
        if let Some(mut second) = second {
            second.run();
            *SECOND.lock() = Some(second);
        }
        self.0.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

impl Second {
    fn run(&mut self) {
        let volume = &*self.volume;
        self.case.list(volume).expect("list during a read");
        read(self.case, volume, &self.file);
        let file = self.case.open(volume).expect("open during a read");
        read(self.case, volume, &file);
        self.count += 1;
    }
}

fn read(case: &Case, volume: &dyn TargetFilesystem, file: &OpenedFile) {
    let mut buffer = vec![0; case.content.len()];
    case.read(volume, file, &mut buffer).expect("read the file");
}

/// Checks a volume that nobody read yet, so that its caches are empty.
pub(super) fn check(case: &'static Case, volume: Box<dyn TargetFilesystem>) {
    let volume: Arc<dyn TargetFilesystem> = volume.into();
    let file = Arc::new(case.open(&*volume).expect("open the file"));
    *SECOND.lock() = Some(Second {
        case,
        volume: Arc::clone(&volume),
        file: Arc::clone(&file),
        count: 0,
    });
    read(case, &*volume, &file);
    case.list(&*volume).expect("list the directory");
    let file = case.open(&*volume).expect("open the file");
    read(case, &*volume, &file);

    let second = SECOND.lock().take();
    let count = second.map_or(0, |second| second.count);
    console::print(format_args!("  {count} requests during another one\n"));
    assert_ne!(count, 0, "no request read the source");
}
