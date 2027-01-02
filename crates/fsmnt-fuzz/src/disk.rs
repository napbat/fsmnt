//! A disk in memory whose changes do not touch the fixture.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};
use fsmnt_testkit::storage_spaces::disk::Sparse;

/// The unit of the damage.
pub const SECTOR: usize = 512;
const PAGE: usize = 4096;
/// The sectors of one read that can get damage. A long read has content, whose bytes change
/// nothing in the parser.
const TRACED: u64 = 64;
/// More reads than one run needs. A loop over a number of the image then ends here, with a
/// backtrace that shows it.
const READS: usize = 1_000_000;

type Pages = BTreeMap<u64, Box<[u8; PAGE]>>;

/// The bytes of a fixture. A page with zeros is not there.
#[derive(Debug, Default)]
pub struct Base {
    pages: Pages,
    length: u64,
}

impl Base {
    /// Takes the bytes of an image.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        let pages = (0..).zip(bytes.chunks(PAGE)).filter_map(|(index, chunk)| {
            let mut page = Box::new([0; PAGE]);
            page[..chunk.len()].copy_from_slice(chunk);
            (*page != [0; PAGE]).then_some((index, page))
        });
        Self {
            pages: pages.collect(),
            length: bytes.len() as u64,
        }
    }
}

impl From<&Sparse> for Base {
    fn from(disk: &Sparse) -> Self {
        let pages = disk.pages();
        Self {
            pages: pages
                .map(|(offset, page)| (offset / PAGE as u64, Box::new(*page)))
                .collect(),
            length: disk.length(),
        }
    }
}

/// A disk that starts with the bytes of a [`Base`]. Copies share their changes.
#[derive(Clone, Debug)]
pub struct Disk(Arc<State>);

#[derive(Debug)]
struct State {
    base: Arc<Base>,
    changes: Mutex<Pages>,
    length: AtomicU64,
    /// The sectors that were read, in the order of the first read.
    trace: Option<Mutex<(Vec<u64>, BTreeSet<u64>)>>,
    /// The thread whose stack counts. Some drivers read ahead in other threads.
    thread: ThreadId,
    /// The lowest address of a local value during a read.
    lowest: AtomicUsize,
    reads: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Disk {
    /// Makes a disk. With `is_traced`, it notes which sectors are read.
    #[must_use]
    pub fn new(base: Arc<Base>, is_traced: bool) -> Self {
        let length = AtomicU64::new(base.length);
        Self(Arc::new(State {
            base,
            changes: Mutex::default(),
            length,
            trace: is_traced.then(Mutex::default),
            thread: thread::current().id(),
            lowest: AtomicUsize::new(usize::MAX),
            reads: AtomicUsize::new(0),
        }))
    }

    /// Returns the sectors that were read.
    #[must_use]
    pub fn sectors_read(&self) -> Vec<u64> {
        let trace = self.0.trace.as_ref();
        trace.map_or_else(Vec::new, |trace| lock(trace).0.clone())
    }

    /// Returns how deep the stack was during a read.
    #[must_use]
    pub fn lowest_stack(&self) -> Option<usize> {
        let lowest = self.0.lowest.load(Ordering::Relaxed);
        (lowest != usize::MAX).then_some(lowest)
    }

    /// Ends the disk at `length`, if it is longer.
    pub fn truncate(&self, length: u64) {
        self.0.length.fetch_min(length, Ordering::Relaxed);
    }

    /// Returns the bytes with all changes.
    #[must_use]
    pub fn to_base(&self) -> Base {
        let copied = |pages: &Pages| -> Pages {
            pages
                .iter()
                .map(|(index, page)| (*index, page.clone()))
                .collect()
        };
        let mut pages = copied(&self.0.base.pages);
        pages.extend(copied(&lock(&self.0.changes)));
        Base {
            pages,
            length: self.0.length.load(Ordering::Relaxed),
        }
    }
}

/// Splits a range at the pages: the page, the offset in it, and the range in the buffer.
fn pieces(
    offset: u64,
    length: usize,
) -> impl Iterator<Item = (u64, usize, std::ops::Range<usize>)> {
    let mut done = 0;
    std::iter::from_fn(move || {
        (done < length).then(|| {
            let position = offset + done as u64;
            let within = usize::try_from(position % PAGE as u64).expect("below a page");
            let start = done;
            done += (PAGE - within).min(length - done);
            (position / PAGE as u64, within, start..done)
        })
    })
}

impl ReadAt for Disk {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let here = 0_u8;
        let here = black_box(&raw const here).addr();
        if thread::current().id() == self.0.thread {
            self.0.lowest.fetch_min(here, Ordering::Relaxed);
        }
        let reads = self.0.reads.fetch_add(1, Ordering::Relaxed);
        assert!(reads < READS, "the image decides how long this takes");
        let left = self.0.length.load(Ordering::Relaxed).saturating_sub(offset);
        let count = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        if let Some(trace) = &self.0.trace {
            let (order, known) = &mut *lock(trace);
            let size = SECTOR as u64;
            let first = offset / size;
            let end = (offset + count as u64) / size;
            for sector in (first..end.max(first + u64::from(count != 0)))
                .take_while(|sector| *sector < first + TRACED)
            {
                if (sector + 1) * size <= self.0.base.length && known.insert(sector) {
                    order.push(sector * size);
                }
            }
        }
        let changes = lock(&self.0.changes);
        for (index, within, range) in pieces(offset, count) {
            let length = range.len();
            match changes
                .get(&index)
                .or_else(|| self.0.base.pages.get(&index))
            {
                Some(page) => buffer[range].copy_from_slice(&page[within..][..length]),
                None => buffer[range].fill(0),
            }
        }
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        Ok(self.0.length.load(Ordering::Relaxed))
    }
}

/// A write after the end makes the disk longer, as it does with a file.
impl WriteAt for Disk {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return Err(fsmnt_parser_core::ErrorKind::InvalidInput.into());
        };
        let mut changes = lock(&self.0.changes);
        for (index, within, range) in pieces(offset, data.len()) {
            let page = changes.entry(index).or_insert_with(|| {
                let old = self.0.base.pages.get(&index);
                old.cloned().unwrap_or_else(|| Box::new([0; PAGE]))
            });
            page[within..][..range.len()].copy_from_slice(&data[range]);
        }
        self.0.length.fetch_max(end, Ordering::Relaxed);
        Ok(data.len())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}
