//! The write side of an exFAT volume.
//!
//! [`ExFatWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `bitmap` allocates and frees clusters.
//! - `table` links the clusters of a stream that is not contiguous.
//! - `marks` owns the dirty flag and the share of clusters in use.
//! - `stream` is the data of one file: a list of clusters that can grow.
//! - `set` makes and changes entry sets, with their checksum and name hash.
//! - `slots` walks over the entry sets of a directory.
//! - `directory` finds, adds and removes the entry sets of a directory.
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
//! Changes of the bitmap, the FAT and the directories wait in a [`StagedSectors`]. They
//! go to the source in groups: when the caller flushes, and when many sectors wait. The
//! data of files goes there at once.
//!
//! The [`Rank`](fsmnt_parser_core::io::Rank) of each change makes sure that no cluster
//! ever has two files. The bitmap gets new clusters first, then comes the link to them,
//! and then the entry set that uses them. An entry set goes before its clusters become
//! free, and a new file gets such clusters only after that. A crash can leave clusters
//! that no entry set uses, also on a device that reorders its writes between two
//! flushes. The dirty flag tells a checker to look for them.
//!
//! One write changes the file entry and the stream entry together, because
//! their checksum covers both. So they are never in two sectors.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fsmnt_parser_core::io::{DEFAULT_STAGE_BYTES, Mirrors, Staged, StagedSectors};
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::open_files::{FilesOwner, OpenFiles};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};

use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::fat::sector_size;
use crate::io::{Read, Seek, SeekFrom, Write};

mod bitmap;
mod directory;
mod file;
mod marks;
mod set;
mod slots;
mod stream;
mod table;
mod tree;

pub use file::ExFatHandle;
pub use tree::ExFatAttributeChange;

use bitmap::Bitmap;
use file::Node;
use marks::Marks;
use stream::{Space, Stream};

/// The smallest number of sectors that wait. An operation needs space for its own ones.
const STAGE_SECTORS: usize = 64;

/// The most sectors that an operation on a name changes.
const SECTORS_OF_CHANGE: usize = 32;

/// Changes the files and directories of an exFAT volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// The changes of the bitmap, the FAT and the directories wait in memory. Call
/// [`flush`](Self::flush) when a program wants its changes to be durable, and some
/// seconds after the last change. A crash loses the operations after the last flush,
/// but it never damages a file that did not change. While changes wait, only
/// [`stage`](Self::stage) shows the volume as it is.
///
/// While an `ExFatWriter` exists, nothing else can write to the volume.
///
/// # Many requests at the same time
///
/// Each thread gives its own `fs`. Requests wait for each other only for the
/// changes of the bitmap, the FAT and the directories, and not for the data of a
/// file:
///
/// - Reads and writes of files run at the same time, also in one file.
/// - Writes after the last valid byte of the same file run one after the other. So a
///   file never includes bytes that nobody wrote.
/// - To cut a file, a request waits for the other requests of that file.
#[derive(Debug)]
pub struct ExFatWriter {
    exfat: Shared<ExFat>,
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
    exfat: Shared<ExFat>,
    space: Space,
    /// The clusters of the root directory, which has no entry set.
    root: Stream,
    marks: Marks,
    /// The open files and directories.
    files: OpenFiles<Node>,
    /// How to make the locks of an open file.
    locks: Locks,
    /// Identifies the next open file.
    next_id: AtomicUsize,
}

impl ExFatWriter {
    /// Opens the volume for changes. It writes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ExFat::new`] and [`ExFat::load_metadata`],
    /// [`ExFatError::NotWritable`] if the layout is not safe to change, and an error
    /// if `locks` gives no lock. A volume with two FATs, which `TexFAT` uses, is not
    /// safe to change.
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
        let mut exfat = ExFat::new(fs)?;
        check_layout(&exfat, fs)?;
        exfat.load_metadata(fs)?;
        let system = exfat.system_files().ok_or(ExFatError::MetadataNotLoaded)?;
        let bitmap = Bitmap::open(&exfat, fs, system.bitmap.0)?;
        let mut space = Space::new(&exfat, bitmap)?;
        let sector_size = sector_size(&exfat);
        // The volume has one FAT.
        let mirrors = Mirrors {
            start: 0,
            length: 0,
            copies: 1,
        };
        let count = (stage_bytes / sector_size).max(STAGE_SECTORS);
        let stage = Shared::try_new(StagedSectors::new(sector_size, count, mirrors)?)?;
        let fs = &mut stage.on(fs);
        // A system file in free clusters would get the data of another file.
        for (first, size) in [system.bitmap, system.upcase_table] {
            let count = space.clusters_for(size)?;
            Stream::new(first, count, false).check(&mut space, fs)?;
        }
        let root = Stream::whole_chain(&mut space, fs, exfat.root_directory_cluster())?;
        let marks = Marks::new(&exfat);
        let files = OpenFiles::new()?;
        let exfat = Shared::try_new(exfat)?;
        Ok(Self {
            was_dirty: marks.was_dirty(),
            owner: files.owner(),
            is_marked: AtomicBool::new(false),
            metadata: Lock::new(
                locks,
                LockRank::Metadata,
                Metadata {
                    exfat: exfat.clone(),
                    space,
                    root,
                    marks,
                    files,
                    locks,
                    next_id: AtomicUsize::new(0),
                },
            )?,
            stage,
            exfat,
        })
    }

    /// The layout of the volume, for reads. Its bitmap is the one from the
    /// start.
    #[must_use]
    pub fn exfat(&self) -> &ExFat {
        &self.exfat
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
    /// [`ExFat`] on the same source with the [`stage`](Self::stage).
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
        let mut free = metadata.space.bitmap.free_count();
        metadata.files.for_each(|node, is_open| {
            if !is_open {
                free += node.removed_clusters();
            }
        });
        free
    }

    /// Writes all changes that wait and the share of clusters in use, and flushes the
    /// source. Then the operations that ended before are durable.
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
        metadata.marks.clear(fs)?;
        fs.flush()?;
        Ok(())
    }

    /// Marks the volume as dirty before its first change.
    fn mark<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        if !self.is_marked.load(Ordering::Acquire) {
            self.metadata.lock().marks.set(fs)?;
            self.is_marked.store(true, Ordering::Release);
        }
        Ok(())
    }
}

impl Metadata {
    fn flush<T: Read + Write + Seek>(&mut self, fs: &mut Staged<'_, T>) -> Result<()> {
        let result = fs.commit().map_err(ExFatError::from);
        self.note_damage(&result);
        result?;
        self.marks.write_percent(&self.space.bitmap, fs)
    }

    /// Runs one operation that changes the volume. The changes wait in the stage.
    fn change<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut Staged<'_, T>,
        operation: impl FnOnce(&mut Self, &mut Staged<'_, T>) -> Result<R>,
    ) -> Result<R> {
        self.marks.set(fs)?;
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
        if matches!(result, Err(ExFatError::Io(_))) {
            self.marks.keep_dirty();
        }
    }

    /// Frees the clusters of the removed files without a handle, or of all
    /// removed files. The handles of a file without clusters are invalid.
    fn free_removed<T: Read + Write + Seek>(&mut self, fs: &mut Staged<'_, T>, all: bool) {
        let (space, marks) = (&mut self.space, &mut self.marks);
        self.files.retain(|node, is_open| {
            if !is_open {
                space.bitmap.release_reserved(node.id());
            }
            if !node.is_removed() || is_open && !all {
                return true;
            }
            if node.close().cut(space, fs, 0).is_err() {
                // The rest of the clusters is lost until a checker frees them.
                marks.keep_dirty();
            }
            false
        });
    }
}

/// Checks that all structures are in their places, so that a write to one of
/// them cannot change another one.
fn check_layout<T: Seek>(exfat: &ExFat, fs: &mut T) -> Result<()> {
    /// The main and the backup boot region.
    const BOOT_SECTORS: u64 = 24;

    let refuse = |reason| Err(ExFatError::NotWritable { reason });
    if exfat.used_backup_boot_sector() || !exfat.boot_checksum_valid() {
        return refuse("its boot region is damaged");
    }
    if exfat.number_of_fats() != 1 {
        return refuse("it has two FATs");
    }
    if exfat.cluster_count() == 0 || exfat.cluster_count() > u32::MAX - 10 {
        return refuse("its number of clusters is invalid");
    }
    if exfat.fat_offset() < BOOT_SECTORS * u64::from(exfat.bytes_per_sector()) {
        return refuse("its FAT is in the boot region");
    }
    if exfat.fat_length_bytes() < (u64::from(exfat.cluster_count()) + 2) * 4 {
        return refuse("its FAT is too small for its clusters");
    }
    if exfat.fat_offset() + exfat.fat_length_bytes() > exfat.cluster_heap_offset() {
        return refuse("its FAT is in its clusters");
    }
    let clusters = u64::from(exfat.cluster_count()) * u64::from(exfat.cluster_size());
    let end = exfat.cluster_heap_offset() + clusters;
    if end > fs.seek(SeekFrom::End(0))? {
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
        length -= u64::try_from(part).map_err(|_| ExFatError::FileTooLarge)?;
    }
    Ok(())
}
