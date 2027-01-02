//! Writes of any bytes to a device that takes only whole sectors.

use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::Ordering;

use fsmnt_parser_core::io::{self, ReadAt, WriteAt};
use fsmnt_parser_core::memory::{Shared, Spare};
use fsmnt_parser_core::sync::{Lock, LockError, LockRank, Locks};
use spin::Mutex;

use super::{Piece, SectorError, SectorReader, clamp};

/// A [`SectorReader`] that also writes.
///
/// A write of a part of a sector reads the sector, changes it, and writes it back.
/// Another write to this sector waits in the meantime, also one of the whole sector,
/// so no byte gets its old value again. All other requests go on at the same time.
pub struct SectorWriter<S> {
    reader: SectorReader<S>,
    /// The writes that run now. Nobody waits for a device or for memory while this is
    /// locked.
    running: Mutex<Vec<Running>>,
    /// Locks for the next writes.
    spare: Spare<WriteLock>,
    locks: Locks,
}

/// The write that runs has it alone. A thread that waits for the write shares it.
type WriteLock = Shared<Lock<()>>;

/// A write on its way to the device.
struct Running {
    start: u64,
    end: u64,
    /// Whether it writes back bytes that are not its own.
    is_part: bool,
    lock: WriteLock,
}

impl Running {
    /// Two writes of whole sectors change only their own bytes.
    fn must_wait_for(&self, other: &Self) -> bool {
        (self.is_part || other.is_part) && self.start < other.end && other.start < self.end
    }
}

impl<S> fmt::Debug for SectorWriter<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SectorWriter")
            .field("length", &self.reader.length)
            .field("sector_size", &self.reader.sector_size)
            .finish_non_exhaustive()
    }
}

impl<S> SectorWriter<S> {
    /// Makes a view of the first `length` bytes of `inner`.
    ///
    /// # Errors
    ///
    /// Returns an error if the sector size is not a power of two, if `length` is not a
    /// multiple of it, or if the system gives no lock.
    pub fn new(inner: S, length: u64, sector_size: u32, locks: Locks) -> Result<Self, SectorError> {
        let reader = SectorReader::new(inner, length, sector_size)?;
        // One write at a time then needs no more memory.
        let spare = Spare::new();
        spare.put(new_lock(locks)?);
        let mut running = Vec::new();
        running.try_reserve(4).map_err(|_| LockError::OutOfMemory)?;
        Ok(Self {
            reader,
            running: Mutex::new(running),
            spare,
            locks,
        })
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.reader.length
    }

    /// Returns the sector size in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.reader.sector_size
    }

    /// Returns the source.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.reader.inner
    }

    /// Runs `write` when no other write is in its way.
    fn in_order(
        &self,
        start: u64,
        length: usize,
        is_part: bool,
        write: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let lock = match self.spare.take() {
            Some(lock) => lock,
            None => new_lock(self.locks)?,
        };
        let result = loop {
            let guard = lock.lock();
            let wanted = Running {
                start,
                end: start + length as u64,
                is_part,
                lock: Shared::clone(&lock),
            };
            let Some(other) = self.enter(wanted)? else {
                let _leave = Leave(self, &lock);
                break write();
            };
            // A thread never waits for a write while it has a lock itself.
            drop(guard);
            drop(other.share());
        };
        self.spare.put(lock);
        result
    }

    /// Adds a write, or returns the lock of one that is in its way.
    fn enter(&self, wanted: Running) -> io::Result<Option<WriteLock>> {
        loop {
            let mut running = self.running.lock();
            if let Some(other) = running.iter().find(|other| wanted.must_wait_for(other)) {
                return Ok(Some(Shared::clone(&other.lock)));
            }
            if running.len() < running.capacity() {
                running.push(wanted);
                return Ok(None);
            }
            let length = running.len() * 2;
            drop(running);

            let mut larger = Vec::new();
            larger
                .try_reserve(length)
                .map_err(|_| LockError::OutOfMemory)?;
            let mut running = self.running.lock();
            if running.capacity() < larger.capacity() {
                larger.append(&mut running);
                core::mem::swap(&mut larger, &mut running);
            }
            // The old list goes after the lock is open.
            drop(running);
        }
    }
}

/// Takes a write off the list, also if the device panics.
struct Leave<'a, S>(&'a SectorWriter<S>, &'a WriteLock);

impl<S> Drop for Leave<'_, S> {
    fn drop(&mut self) {
        let mut running = self.0.running.lock();
        let index = running
            .iter()
            .position(|write| Shared::is_same(&write.lock, self.1));
        let done = index.map(|index| running.swap_remove(index));
        drop(running);
        drop(done);
    }
}

fn new_lock(locks: Locks) -> Result<WriteLock, LockError> {
    let lock = Lock::new(locks, LockRank::Device, ())?;
    Ok(Shared::try_new(lock)?)
}

impl<S: WriteAt> SectorWriter<S> {
    /// Writes whole sectors. A buffer from before the write is then old.
    fn write_sectors(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let result = self.reader.inner.write_all_at(offset, data);
        // A write that failed can also have changed the device.
        self.reader.writes.fetch_add(1, Ordering::Release);
        result
    }

    fn write_part(&self, sector: u64, start: usize, data: &[u8]) -> io::Result<()> {
        let mut buffer = self.reader.load(sector)?;
        buffer.content = None;
        buffer.sector_mut()[start..start + data.len()].copy_from_slice(data);
        let result = self.write_sectors(sector, buffer.sector());
        self.reader.buffers.put(buffer);
        result
    }
}

impl<S: ReadAt> ReadAt for SectorWriter<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.reader.size()
    }
}

impl<S: WriteAt> WriteAt for SectorWriter<S> {
    fn write_at(&self, mut offset: u64, data: &[u8]) -> io::Result<usize> {
        let wanted = clamp(data.len(), self.reader.length.saturating_sub(offset));
        let mut data = &data[..wanted];
        while !data.is_empty() {
            let count = match self.reader.piece(offset, data.len()) {
                Piece::Whole(count) => {
                    let write = || self.write_sectors(offset, &data[..count]);
                    self.in_order(offset, count, false, write)?;
                    count
                }
                Piece::Part { sector, start, end } => {
                    let count = end - start;
                    let write = || self.write_part(sector, start, &data[..count]);
                    self.in_order(sector, self.reader.sector_size as usize, true, write)?;
                    count
                }
            };
            offset += count as u64;
            data = &data[count..];
        }
        Ok(wanted)
    }

    fn flush(&self) -> io::Result<()> {
        self.reader.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::test_support::Memory;

    /// A disk of 32 bytes with sectors of 4 bytes.
    fn writer() -> SectorWriter<Memory> {
        let bytes: Vec<u8> = (0_u8..32).collect();
        let locks = fsmnt_testkit::checked_locks();
        SectorWriter::new(Memory::new(&bytes, 4), 32, 4, locks).expect("the geometry is valid")
    }

    #[test]
    fn each_write_changes_only_its_bytes() {
        for start in 0..32 {
            for length in 1..=32 - start {
                let writer = writer();
                let mut expected = writer.reader.inner.bytes();
                let mut before = [0; 32];
                // The writer keeps a sector from before the write.
                writer.read_exact_at(1, &mut before[..2]).expect("read");
                expected[start..start + length].fill(0xff);
                let data = alloc::vec![0xff; length];
                writer.write_all_at(start as u64, &data).expect("write");
                assert_eq!(writer.reader.inner.bytes(), expected);
                writer.read_exact_at(1, &mut before[..2]).expect("read");
                assert_eq!(before[..2], expected[1..3]);
            }
        }
    }

    #[test]
    fn a_write_stops_at_the_end() {
        let writer = writer();
        assert_eq!(writer.write_at(30, &[1; 8]).expect("write"), 2);
        assert_eq!(writer.write_at(32, &[1; 8]).expect("write"), 0);
    }
}
