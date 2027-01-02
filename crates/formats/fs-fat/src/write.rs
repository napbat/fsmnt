//! The write side of a FAT volume.
//!
//! [`FatWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `table` allocates and frees clusters in all copies of the FAT.
//! - `marks` owns the dirty bits and the `FSInfo` structure.
//! - `chain` is the data of one file: a list of clusters that can grow.
//! - `slots` walks over the 32-byte slots of a directory.
//! - `name` makes the short name and the slots of a new name.
//! - `directory` finds, adds and removes the entries of a directory.
//! - `file` reads and writes the data of open files.
//! - `tree` creates, removes and moves files and directories.
//!
//! # Locks
//!
//! A request locks in this order: the open file, its growth, the metadata. It
//! reads and writes the data of files without the lock of the metadata, and it
//! follows the chain of a file on the source. This is safe, because a change only
//! adds clusters after the end that the request knows. To cut a file, a request has
//! the lock of the file alone.
//!
//! # Order of the writes
//!
//! Changes of the FAT and the directories wait in a [`StagedSectors`]. They go to the
//! source in groups: when the caller flushes, and when many sectors wait. The data of
//! files goes there at once.
//!
//! The [`Rank`](fsmnt_parser_core::io::Rank) of each change makes sure that no cluster
//! ever has two files. New clusters come first, as a chain of their own, then the link
//! to that chain, and then the entry with the new size. An entry goes before its
//! clusters become free, and a new file gets such clusters only after that. A crash can
//! leave clusters that no entry uses, also on a device that reorders its writes between
//! two flushes. The dirty bits tell a checker to look for them.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fsmnt_parser_core::io::{DEFAULT_STAGE_BYTES, Mirrors, Staged, StagedSectors};
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::open_files::{FilesOwner, OpenFiles};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};

use crate::error::{FatError, Result};
use crate::fat::Fat;
use crate::io::{Read, Seek, SeekFrom, Write};

mod chain;
mod directory;
mod file;
mod marks;
mod name;
mod slots;
mod table;
mod tree;

pub use file::FatHandle;
pub use tree::FatAttributeChange;

use file::Node;
use marks::Marks;
use table::Table;

/// The smallest number of sectors that wait. An operation needs space for its own ones.
const STAGE_SECTORS: usize = 64;

/// The most sectors that an operation on a name changes.
const SECTORS_OF_CHANGE: usize = 32;

/// Changes the files and directories of a FAT volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// The changes of the FAT and the directories wait in memory. Call
/// [`flush`](Self::flush) when a program wants its changes to be durable, and some
/// seconds after the last change. A crash loses the operations after the last flush,
/// but it never damages a file that did not change. While changes wait, only
/// [`stage`](Self::stage) shows the volume as it is.
///
/// While a `FatWriter` exists, nothing else can write to the volume.
///
/// # Many requests at the same time
///
/// Each thread gives its own `fs`. Requests wait for each other only for the
/// changes of the FAT and the directories, and not for the data of a file:
///
/// - Reads and writes of files run at the same time, also in one file.
/// - Writes that make the same file longer run one after the other. So its size
///   never includes bytes that nobody wrote.
/// - To cut a file, a request waits for the other requests of that file.
#[derive(Debug)]
pub struct FatWriter {
    fat: Fat,
    was_dirty: bool,
    metadata: Lock<Metadata>,
    /// Recognizes the handles without the lock.
    owner: FilesOwner,
    /// Whether the volume is surely marked as dirty.
    is_marked: AtomicBool,
    stage: Shared<StagedSectors>,
}

/// The tables and the directories, which one request changes at a time.
///
/// A request that reads a directory only shares the lock.
#[derive(Debug)]
struct Metadata {
    fat: Fat,
    table: Table,
    marks: Marks,
    /// The open files and directories.
    files: OpenFiles<Node>,
    /// How to make the locks of an open file.
    locks: Locks,
    /// Identifies the next open file.
    next_id: AtomicUsize,
}

impl FatWriter {
    /// Opens the volume for changes. It counts the free clusters, so it reads
    /// one copy of the FAT. It writes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Fat::new`], [`FatError::NotWritable`] if the
    /// layout is not safe to change, and an error if `locks` gives no lock.
    pub fn new<T: Read + Write + Seek>(fs: &mut T, locks: Locks) -> Result<Self> {
        Self::with_stage(fs, locks, DEFAULT_STAGE_BYTES)
    }

    /// Does the same, and chooses the memory for the changes that wait. The open
    /// allocates all of it.
    ///
    /// With less, the changes go to the device more often. The smallest value is 64
    /// sectors, also for zero.
    ///
    /// # Errors
    ///
    /// See [`new`](Self::new).
    pub fn with_stage<T: Read + Write + Seek>(
        fs: &mut T,
        locks: Locks,
        stage_bytes: usize,
    ) -> Result<Self> {
        let fat = Fat::new(fs)?;
        check_layout(&fat, fs)?;
        let (start, length, copies) = fat.written_tables();
        let sector_size = usize::from(fat.sector_size());
        let stage = Shared::try_new(StagedSectors::new(
            sector_size,
            (stage_bytes / sector_size).max(STAGE_SECTORS),
            Mirrors {
                start,
                length,
                copies,
            },
        )?)?;
        let mut table = Table::new(&fat, fat.free_clusters(fs)?)?;
        let marks = Marks::read(&fat, &mut table, &mut stage.on(fs))?;
        let files = OpenFiles::new()?;
        Ok(Self {
            was_dirty: marks.was_dirty(),
            owner: files.owner(),
            is_marked: AtomicBool::new(false),
            metadata: Lock::new(
                locks,
                LockRank::Metadata,
                Metadata {
                    fat: fat.clone(),
                    table,
                    marks,
                    files,
                    locks,
                    next_id: AtomicUsize::new(0),
                },
            )?,
            stage,
            fat,
        })
    }

    /// The layout of the volume, for reads.
    #[must_use]
    pub fn fat(&self) -> &Fat {
        &self.fat
    }

    /// Whether the last writer did not close the volume, so it can have errors.
    ///
    /// Such a volume stays dirty, because only a checker can repair it.
    #[must_use]
    pub fn was_dirty(&self) -> bool {
        self.was_dirty
    }

    /// The changes that wait. Give a reader of the volume a
    /// [`StagedSource`](fsmnt_parser_core::io::StagedSource) with them.
    #[must_use]
    pub const fn stage(&self) -> &Shared<StagedSectors> {
        &self.stage
    }

    /// Calls `read` while no directory and no table changes. So `read` can use
    /// [`Fat`] on the same source with the [`stage`](Self::stage).
    ///
    /// `read` must not use this writer, because a thread cannot lock two times.
    pub fn without_changes<R>(&self, read: impl FnOnce() -> R) -> R {
        let _metadata = self.metadata.share();
        read()
    }

    /// Returns the number of free clusters.
    ///
    /// This includes the clusters of removed files that no handle uses. The next
    /// change frees them.
    #[must_use]
    pub fn free_clusters(&self) -> u32 {
        let metadata = self.metadata.share();
        let mut free = metadata.table.free_count();
        metadata.files.for_each(|node, is_open| {
            if !is_open {
                free += node.removed_clusters();
            }
        });
        free
    }

    /// Writes all changes that wait and the `FSInfo` structure, and flushes the source.
    /// Then the operations that ended before are durable.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn flush<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        self.metadata.lock().flush(&mut self.stage.on(fs))?;
        Ok(fs.flush()?)
    }

    /// Ends the changes: it frees the clusters of all removed files, and marks
    /// the volume as clean.
    ///
    /// The handles of removed files become invalid. The volume stays dirty if
    /// it was dirty before, or if a change failed in the middle.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn finish<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        *self.is_marked.get_mut() = false;
        let fs = &mut self.stage.on(fs);
        let metadata = self.metadata.get_mut();
        metadata.free_removed(fs, true);
        metadata.flush(fs)?;
        fs.flush()?;
        metadata.marks.clear(&mut metadata.table, fs)?;
        fs.flush()?;
        Ok(())
    }

    /// Marks the volume as dirty before its first change.
    fn mark<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        if !self.is_marked.load(Ordering::Acquire) {
            let metadata = &mut *self.metadata.lock();
            metadata
                .marks
                .set(&mut metadata.table, &mut self.stage.on(fs))?;
            self.is_marked.store(true, Ordering::Release);
        }
        Ok(())
    }
}

impl Metadata {
    fn flush<T: Read + Write + Seek>(&mut self, fs: &mut Staged<'_, T>) -> Result<()> {
        let result = fs.commit().map_err(FatError::from);
        self.note_damage(&result);
        result?;
        self.marks.write_info(&self.table, fs)
    }

    /// Runs one operation that changes the volume. The changes wait in the stage.
    fn change<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut Staged<'_, T>,
        operation: impl FnOnce(&mut Self, &mut Staged<'_, T>) -> Result<R>,
    ) -> Result<R> {
        self.marks.set(&mut self.table, fs)?;
        self.free_removed(fs, false);
        // If the device fails, it should do so before the operation starts.
        let result = match fs.make_room(SECTORS_OF_CHANGE) {
            Ok(()) => operation(self, fs),
            Err(error) => Err(error.into()),
        };
        self.note_damage(&result);
        result
    }

    /// Leaves the volume dirty after a failed write, which can leave an operation
    /// half done.
    fn note_damage<R>(&mut self, result: &Result<R>) {
        if matches!(result, Err(FatError::Io(_))) {
            self.marks.keep_dirty();
        }
    }

    /// Frees the clusters of the removed files without a handle, or of all
    /// removed files. The handles of a file without clusters are invalid.
    fn free_removed<T: Read + Write + Seek>(&mut self, fs: &mut Staged<'_, T>, all: bool) {
        let (table, marks) = (&mut self.table, &mut self.marks);
        self.files.retain(|node, is_open| {
            if !is_open {
                table.release_reserved(node.id());
            }
            if !node.is_removed() || is_open && !all {
                return true;
            }
            if node.close().cut(table, fs, 0).is_err() {
                // The rest of the clusters is lost until a checker frees them.
                marks.keep_dirty();
            }
            false
        });
    }
}

/// Checks that all structures are in their places, so that a write to one of
/// them cannot change another one.
fn check_layout<T: Seek>(fat: &Fat, fs: &mut T) -> Result<()> {
    let refuse = |reason| Err(FatError::NotWritable { reason });
    if fat.fat_start_sector() == 0 {
        return refuse("it has no reserved sectors");
    }
    if fat.fat_count() == 0 {
        return refuse("it has no FAT");
    }
    if fat.total_clusters() == 0 {
        return refuse("it has no clusters");
    }
    let entries = u64::from(fat.total_clusters()) + 2;
    let table = entries * u64::from(fat.fat_type().entry_bits());
    if table.div_ceil(8) > u64::from(fat.sectors_per_fat()) * u64::from(fat.sector_size()) {
        return refuse("its FAT is too small for its clusters");
    }
    if fat.size() > fs.seek(SeekFrom::End(0))? {
        return refuse("it is larger than its source");
    }
    Ok(())
}

fn read_at<T: Read + Seek>(fs: &mut T, offset: u64, data: &mut [u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.read_exact(data)?)
}

fn write_at<T: Write + Seek>(fs: &mut T, offset: u64, data: &[u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.write_all(data)?)
}

/// Fills a part of the volume with zeros.
fn write_zeros<T: Write + Seek>(fs: &mut T, offset: u64, mut length: u64) -> Result<()> {
    const ZEROS: &[u8] = &[0; 4096];
    fs.seek(SeekFrom::Start(offset))?;
    while length > 0 {
        let part = usize::try_from(length).map_or(ZEROS.len(), |length| length.min(ZEROS.len()));
        fs.write_all(&ZEROS[..part])?;
        length -= u64::try_from(part).map_err(|_| FatError::BpbOverflow)?;
    }
    Ok(())
}
