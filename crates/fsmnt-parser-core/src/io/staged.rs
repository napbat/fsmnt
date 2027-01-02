//! Changed sectors that wait in memory until they go to the device in groups.
//!
//! A writer changes the same few sectors again and again: a table sector for each new
//! cluster, and a directory sector for each new size. [`StagedSectors`] keeps them, so
//! that many operations need one write.
//!
//! # Order
//!
//! Each change has a [`Rank`]. [`commit`](Staged::commit) writes the ranks one after
//! the other, and flushes the device in between. So a stop at any point, also of a
//! device that reorders its writes, leaves all changes of the lower ranks, some
//! sectors of one rank, and nothing of the higher ranks.
//!
//! One sector can have a version for several ranks, because a table sector holds both
//! clusters that are new and clusters that become free. A change of one rank also goes
//! to the versions of the higher ranks. If a higher rank changed the same bytes
//! before, the ranks cannot hold both values. Then [`put`](Staged::put) writes all
//! that waits, and goes on with an empty stage.
//!
//! So a commit can happen in the middle of an operation. An operation must therefore
//! make its changes in an order that is safe too.
//!
//! # Memory
//!
//! The space for the sectors has a fixed size, and [`StagedSectors::new`] allocates
//! all of it. So no change fails for lack of memory.
//!
//! # Threads
//!
//! The writer makes sure that only one thread at a time changes the stage. Any number
//! of threads can read at the same time, also during a commit. No lock is held
//! during I/O.

use alloc::vec::Vec;
use core::fmt;

use spin::RwLock;

use super::{ErrorKind, Read, ReadAt, Result, Seek, SeekFrom, Write, seek_target};
use crate::memory::{OutOfMemory, Shared, Spare, try_zeroed};

/// The memory for the sectors that wait, if the caller does not choose it. With less, the
/// flushes of a large copy take longer than its writes.
#[cfg(feature = "std")]
pub const DEFAULT_STAGE_BYTES: usize = 256 * 1024;
/// The memory for the sectors that wait, if the caller does not choose it. A system
/// without `std` can have little memory, and a copy of large files is then slower.
#[cfg(not(feature = "std"))]
pub const DEFAULT_STAGE_BYTES: usize = 64 * 1024;

/// When a change goes to the device, from the first to the last.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Rank {
    /// New structures that nothing on the device uses.
    New,
    /// A link from an old structure to a new one.
    Link,
    /// The end of an old entry, or a smaller size in it.
    Erase,
    /// Parts of a new entry that mean nothing without its head.
    Tail,
    /// The head of a new entry, or new values in an old one.
    Head,
    /// What only an old entry needed.
    End,
    /// Space that is free now.
    Free,
}

impl Rank {
    const ALL: [Self; 7] = [
        Self::New,
        Self::Link,
        Self::Erase,
        Self::Tail,
        Self::Head,
        Self::End,
        Self::Free,
    ];
}

/// A part of the source that has copies directly after it.
#[derive(Clone, Copy, Debug)]
pub struct Mirrors {
    /// The offset of the first copy. Only this one is read and changed.
    pub start: u64,
    /// The length of one copy.
    pub length: u64,
    /// The number of copies, with the first one.
    pub copies: u8,
}

/// The most bytes of one write.
const LARGEST_WRITE: usize = 32 * 1024;

/// A version of a sector.
#[derive(Clone, Copy, Debug)]
struct Version {
    sector: u64,
    rank: Rank,
    slot: usize,
}

struct Inner {
    /// In the order of the sectors, and of the ranks of one sector.
    versions: Vec<Version>,
    /// The slots of `bytes` without a version.
    unused: Vec<usize>,
    bytes: Vec<u8>,
    /// How often the stage became empty.
    commits: u64,
    /// The last whole sector that the writer read from the device. It reads a sector of
    /// a table for a search, and again to change it.
    recent: Option<u64>,
    recent_bytes: Vec<u8>,
}

/// Buffers for the one thread that changes the stage.
struct Scratch {
    sector: Vec<u8>,
    run: Vec<u8>,
}

/// The changed sectors of a volume. See the module documentation.
pub struct StagedSectors {
    sector_size: usize,
    mirrors: Mirrors,
    inner: RwLock<Inner>,
    scratch: Spare<Scratch>,
}

impl fmt::Debug for StagedSectors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedSectors")
            .field("waiting", &self.waiting())
            .finish_non_exhaustive()
    }
}

impl Inner {
    fn slot(&self, slot: usize, size: usize) -> &[u8] {
        &self.bytes[slot * size..][..size]
    }

    /// The versions of a sector, from the lowest rank on.
    fn versions_of(&self, sector: u64) -> &[Version] {
        let start = self.versions.partition_point(|have| have.sector < sector);
        let rest = &self.versions[start..];
        &rest[..rest.partition_point(|have| have.sector == sector)]
    }

    /// The version that the device has after the changes up to `rank`.
    fn version_at(&self, sector: u64, rank: Rank) -> Option<Version> {
        let versions = self.versions_of(sector).iter();
        versions.rev().find(|have| have.rank <= rank).copied()
    }

    /// Calls `visit` for each part of `length` bytes at `offset` in one sector, with
    /// its place in the range and its newest content.
    fn for_each_sector(
        &self,
        size: usize,
        offset: u64,
        length: usize,
        mut visit: impl FnMut(usize, &[u8]),
    ) {
        let wide = size as u64;
        let end = offset.saturating_add(length as u64);
        let first = offset / wide;
        let start = self.versions.partition_point(|have| have.sector < first);
        let versions = self.versions[start..].iter();
        let mut versions = versions
            .take_while(|have| have.sector.saturating_mul(wide) < end)
            .peekable();
        while let Some(version) = versions.next() {
            if versions
                .peek()
                .is_some_and(|next| next.sector == version.sector)
            {
                continue;
            }
            let sector = version.sector * wide;
            let (from, to) = (sector.max(offset), (sector + wide).min(end));
            let within = narrow(from - sector);
            let content = &self.slot(version.slot, size)[within..][..narrow(to - from)];
            visit(narrow(from - offset), content);
        }
    }
}

/// Converts a length that is at most the one of a buffer.
fn narrow(length: u64) -> usize {
    usize::try_from(length).unwrap_or(usize::MAX)
}

impl StagedSectors {
    /// Makes an empty stage for `count` versions of sectors with `sector_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    ///
    /// # Panics
    ///
    /// Panics if the size or the count is zero.
    pub fn new(
        sector_size: usize,
        count: usize,
        mirrors: Mirrors,
    ) -> core::result::Result<Self, OutOfMemory> {
        assert!(sector_size > 0 && count > 0, "a stage has space");
        let mut versions = Vec::new();
        versions.try_reserve_exact(count)?;
        let mut unused = Vec::new();
        unused.try_reserve_exact(count)?;
        unused.extend((0..count).rev());
        let scratch = Spare::new();
        scratch.put(Scratch {
            sector: try_zeroed(sector_size)?,
            run: try_zeroed(LARGEST_WRITE.max(sector_size))?,
        });
        Ok(Self {
            sector_size,
            mirrors,
            inner: RwLock::new(Inner {
                versions,
                unused,
                bytes: try_zeroed(sector_size.checked_mul(count).ok_or(OutOfMemory)?)?,
                commits: 0,
                recent: None,
                recent_bytes: try_zeroed(sector_size)?,
            }),
            scratch,
        })
    }

    /// Returns the number of versions that wait for a commit.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.inner.read().versions.len()
    }

    /// Returns the number of bytes that the device writes together.
    #[must_use]
    pub const fn sector_size(&self) -> u64 {
        self.sector_size as u64
    }

    /// Returns a number that changes with each commit. A cache of what the device has
    /// after some rank is old then.
    #[must_use]
    pub fn commits(&self) -> u64 {
        self.inner.read().commits
    }

    /// Shows `fs` with the changes that wait.
    pub const fn on<'a, T>(&'a self, fs: &'a mut T) -> Staged<'a, T> {
        Staged {
            fs,
            stage: self,
            position: 0,
        }
    }

    /// Reads at `offset` with the changes that wait. `read` reads from the device.
    fn read_with(
        &self,
        offset: u64,
        buffer: &mut [u8],
        mut read: impl FnMut(&mut [u8]) -> Result<usize>,
    ) -> Result<usize> {
        loop {
            let commits = {
                let inner = self.inner.read();
                let mut covered = 0;
                inner.for_each_sector(self.sector_size, offset, buffer.len(), |place, bytes| {
                    buffer[place..][..bytes.len()].copy_from_slice(bytes);
                    covered += bytes.len();
                });
                if covered == buffer.len() {
                    return Ok(covered);
                }
                inner.commits
            };
            let count = read(buffer)?;
            let inner = self.inner.read();
            // A commit in between can have written what the device did not have at
            // the time of the read.
            if inner.commits == commits {
                inner.for_each_sector(self.sector_size, offset, count, |place, bytes| {
                    buffer[place..][..bytes.len()].copy_from_slice(bytes);
                });
                return Ok(count);
            }
        }
    }

    /// Stores the bytes of a sector as its version of `rank`. `part` has the change,
    /// which also goes to the versions of the higher ranks. Returns `false` if there is
    /// no space.
    fn store(
        &self,
        sector: u64,
        rank: Rank,
        content: &[u8],
        (start, part): (usize, &[u8]),
    ) -> bool {
        let size = self.sector_size;
        let mut inner = self.inner.write();
        let inner = &mut *inner;
        let key = (sector, rank);
        let place = inner
            .versions
            .binary_search_by_key(&key, |have| (have.sector, have.rank));
        let first = match place {
            Ok(index) => index,
            Err(index) => {
                let Some(slot) = inner.unused.pop() else {
                    return false;
                };
                inner.bytes[slot * size..][..size].copy_from_slice(content);
                inner.versions.insert(index, Version { sector, rank, slot });
                index
            }
        };
        for version in &inner.versions[first..] {
            if version.sector != sector {
                break;
            }
            inner.bytes[version.slot * size + start..][..part.len()].copy_from_slice(part);
        }
        true
    }

    /// Copies the next sectors of `rank` that are together into `run`, and returns the
    /// first sector and the number of bytes. `next` is the place to go on.
    fn next_run(&self, rank: Rank, next: &mut usize, run: &mut [u8]) -> Option<(u64, usize)> {
        let size = self.sector_size;
        let inner = self.inner.read();
        let mut first = None;
        let mut length = 0;
        for version in &inner.versions[*next..] {
            if version.rank == rank {
                let start = *first.get_or_insert(version.sector);
                let is_next = version.sector - start == (length / size) as u64
                    && self.is_mirrored(version.sector) == self.is_mirrored(start);
                if !is_next || length + size > run.len() {
                    break;
                }
                run[length..][..size].copy_from_slice(inner.slot(version.slot, size));
                length += size;
            }
            *next += 1;
        }
        first.map(|first| (first, length))
    }

    /// Forgets the recent sector if a write changes it.
    fn forget_recent(&self, offset: u64, length: usize) {
        let size = self.sector_size();
        let is_changed = |sector: u64| {
            let start = sector * size;
            start < offset.saturating_add(length as u64) && offset < start + size
        };
        if self.inner.read().recent.is_some_and(is_changed) {
            self.inner.write().recent = None;
        }
    }

    fn is_mirrored(&self, sector: u64) -> bool {
        let offset = sector * self.sector_size as u64;
        let Mirrors { start, length, .. } = self.mirrors;
        offset >= start && offset - start < length
    }

    fn clear(&self) {
        let mut inner = self.inner.write();
        let inner = &mut *inner;
        inner.commits += 1;
        inner.recent = None;
        // The list has space for all slots from the start.
        inner
            .unused
            .extend(inner.versions.drain(..).map(|have| have.slot));
    }
}

/// The source of a volume with the changes that wait in its [`StagedSectors`].
///
/// A read gives the newest bytes. A [`Write`] goes directly to the device. It is for
/// the data of files, and for new space that nothing uses. All other changes go through
/// [`put`](Self::put).
pub struct Staged<'a, T> {
    fs: &'a mut T,
    stage: &'a StagedSectors,
    position: u64,
}

impl<T> fmt::Debug for Staged<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Staged")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl<T: Read + Seek> Read for Staged<'_, T> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let (fs, position) = (&mut *self.fs, self.position);
        let count = self.stage.read_with(position, buffer, |buffer| {
            fs.seek(SeekFrom::Start(position))?;
            fs.read(buffer)
        })?;
        self.position += count as u64;
        Ok(count)
    }
}

impl<T: Seek> Seek for Staged<'_, T> {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        let length = match position {
            SeekFrom::End(_) => self.fs.seek(SeekFrom::End(0))?,
            SeekFrom::Start(_) | SeekFrom::Current(_) => 0,
        };
        self.position =
            seek_target(position, self.position, length).ok_or(ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

impl<T: Write + Seek> Write for Staged<'_, T> {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.stage.forget_recent(self.position, data.len());
        self.fs.seek(SeekFrom::Start(self.position))?;
        let count = self.fs.write(data)?;
        self.position += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> Result<()> {
        self.fs.flush()
    }
}

impl<T> Staged<'_, T> {
    /// Returns the stage.
    #[must_use]
    pub const fn stage(&self) -> &StagedSectors {
        self.stage
    }
}

impl<T: Read + Seek> Staged<'_, T> {
    /// Reads what the device has at `offset` after all changes up to `rank`. Only the
    /// writer can use it, not a request that reads at the same time.
    ///
    /// # Errors
    ///
    /// Returns an error if the device cannot be read.
    pub fn read_at_rank(&mut self, rank: Rank, offset: u64, buffer: &mut [u8]) -> Result<()> {
        let size = self.stage.sector_size;
        let mut done = 0;
        while done < buffer.len() {
            let place = offset + done as u64;
            let (sector, within) = (place / size as u64, narrow(place % size as u64));
            let length = (size - within).min(buffer.len() - done);
            let part = &mut buffer[done..done + length];
            let inner = self.stage.inner.read();
            if let Some(version) = inner.version_at(sector, rank) {
                part.copy_from_slice(&inner.slot(version.slot, size)[within..][..length]);
            } else if inner.recent == Some(sector) {
                part.copy_from_slice(&inner.recent_bytes[within..][..length]);
            } else {
                drop(inner);
                self.fs.seek(SeekFrom::Start(place))?;
                self.fs.read_exact(part)?;
                if length == size {
                    let mut inner = self.stage.inner.write();
                    inner.recent = Some(sector);
                    inner.recent_bytes.copy_from_slice(part);
                }
            }
            done += length;
        }
        Ok(())
    }

    /// Returns the byte that the device has at `offset` after all changes up to
    /// `rank`. `newest` is the byte after all changes, which it mostly is.
    ///
    /// # Errors
    ///
    /// Returns an error if the device cannot be read.
    pub fn byte_at_rank(&mut self, rank: Rank, offset: u64, newest: u8) -> Result<u8> {
        let mut byte = [newest];
        if self.changes_after(rank, offset / self.stage.sector_size as u64) {
            self.read_at_rank(rank, offset, &mut byte)?;
        }
        Ok(byte[0])
    }

    /// Whether a sector has a version of a higher rank.
    fn changes_after(&self, rank: Rank, sector: u64) -> bool {
        let inner = self.stage.inner.read();
        let newest = inner.versions_of(sector).last();
        newest.is_some_and(|newest| newest.rank > rank)
    }

    /// Returns the first of `ranks` after which `is_there` is true for the byte at
    /// `offset`. It is true for the newest byte.
    ///
    /// # Errors
    ///
    /// Returns an error if the device cannot be read.
    pub fn first_rank(
        &mut self,
        ranks: &[Rank],
        offset: u64,
        is_there: impl Fn(u8) -> bool,
    ) -> Result<Option<Rank>> {
        let sector = offset / self.stage.sector_size as u64;
        for &rank in ranks {
            if !self.changes_after(rank, sector) {
                return Ok(Some(rank));
            }
            let mut byte = [0];
            self.read_at_rank(rank, offset, &mut byte)?;
            if is_there(byte[0]) {
                return Ok(Some(rank));
            }
        }
        Ok(None)
    }
}

impl<T: Read + Write + Seek> Staged<'_, T> {
    /// Changes the bytes at `offset`. The change waits for a commit of its rank.
    ///
    /// This writes all waiting changes if the stage is full, or if a higher rank
    /// changed the same bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the device fails. Then the change is not there, or only in
    /// the first sectors.
    pub fn put(&mut self, rank: Rank, offset: u64, data: &[u8]) -> Result<()> {
        self.with_scratch(|staged, scratch| {
            let size = staged.stage.sector_size;
            let (mut place, mut rest) = (offset, data);
            while !rest.is_empty() {
                let within = narrow(place % size as u64);
                let (part, after) = rest.split_at(rest.len().min(size - within));
                staged.put_in_sector(scratch, rank, place / size as u64, (within, part))?;
                place += part.len() as u64;
                rest = after;
            }
            Ok(())
        })
    }

    fn put_in_sector(
        &mut self,
        scratch: &mut Scratch,
        rank: Rank,
        sector: u64,
        (start, part): (usize, &[u8]),
    ) -> Result<()> {
        let size = self.stage.sector_size;
        let range = start..start + part.len();
        // The second time, the stage is empty.
        for _ in 0..2 {
            let offset = sector * size as u64;
            self.read_at_rank(rank, offset, &mut scratch.sector)?;
            let is_changed_later = {
                let inner = self.stage.inner.read();
                let newest = inner.versions_of(sector).last();
                newest.is_some_and(|newest| {
                    newest.rank > rank
                        && inner.slot(newest.slot, size)[range.clone()]
                            != scratch.sector[range.clone()]
                })
            };
            if !is_changed_later
                && (scratch.sector[range.clone()] == *part
                    || self
                        .stage
                        .store(sector, rank, &scratch.sector, (start, part)))
            {
                return Ok(());
            }
            self.commit_with(scratch)?;
        }
        Err(ErrorKind::Other.into())
    }

    /// Writes the waiting changes if there is no space for `count` more sectors. An
    /// operation calls it before its first change, so that it does not stop in the
    /// middle when the device fails.
    ///
    /// # Errors
    ///
    /// Returns an error if the device fails.
    pub fn make_room(&mut self, count: usize) -> Result<()> {
        if self.stage.inner.read().unused.len() < count {
            self.commit()?;
        }
        Ok(())
    }

    /// Writes all waiting changes in the order of their ranks.
    ///
    /// The device can still hold the last rank back. Flush it to make the changes
    /// durable.
    ///
    /// # Errors
    ///
    /// Returns an error if the device fails. All changes then still wait, and the next
    /// commit writes them again.
    pub fn commit(&mut self) -> Result<()> {
        self.with_scratch(Self::commit_with)
    }

    fn commit_with(&mut self, scratch: &mut Scratch) -> Result<()> {
        let stage = self.stage;
        if stage.waiting() == 0 {
            return Ok(());
        }
        for rank in Rank::ALL {
            let mut next = 0;
            let mut is_first = rank > Rank::New;
            while let Some((sector, length)) = stage.next_run(rank, &mut next, &mut scratch.run) {
                // The lower ranks come before this one, and so does the data of files.
                if core::mem::take(&mut is_first) {
                    self.fs.flush()?;
                }
                self.write_run(sector, &scratch.run[..length])?;
            }
        }
        stage.clear();
        Ok(())
    }

    fn write_run(&mut self, sector: u64, data: &[u8]) -> Result<()> {
        let Mirrors { length, copies, .. } = self.stage.mirrors;
        let copies = if self.stage.is_mirrored(sector) {
            copies
        } else {
            1
        };
        for copy in 0..u64::from(copies) {
            let offset = sector * self.stage.sector_size as u64 + copy * length;
            self.fs.seek(SeekFrom::Start(offset))?;
            self.fs.write_all(data)?;
        }
        Ok(())
    }

    fn with_scratch<R>(
        &mut self,
        work: impl FnOnce(&mut Self, &mut Scratch) -> Result<R>,
    ) -> Result<R> {
        // Only the thread that changes the stage takes it.
        let mut scratch = self.stage.scratch.take().ok_or(ErrorKind::Other)?;
        let result = work(self, &mut scratch);
        self.stage.scratch.put(scratch);
        result
    }
}

/// A source with the changes that wait in its [`StagedSectors`], for a reader that uses
/// the volume beside the writer.
#[derive(Debug)]
pub struct StagedSource<S> {
    source: S,
    stage: Shared<StagedSectors>,
}

impl<S> StagedSource<S> {
    /// Shows `source` with the changes in `stage`.
    pub const fn new(source: S, stage: Shared<StagedSectors>) -> Self {
        Self { source, stage }
    }

    /// Returns the source without the changes.
    pub const fn source(&self) -> &S {
        &self.source
    }
}

impl<S: ReadAt> ReadAt for StagedSource<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.stage
            .read_with(offset, buffer, |buffer| self.source.read_at(offset, buffer))
    }

    fn size(&self) -> Result<u64> {
        self.source.size()
    }
}

#[cfg(test)]
mod tests;
