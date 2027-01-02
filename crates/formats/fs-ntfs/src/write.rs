//! The write side of an NTFS volume.
//!
//! [`NtfsWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `runs` is a list of data runs, and `bitmap` allocates clusters and records.
//! - `attribute` and `inode` read a file from its records and find a place for
//!   each attribute when they store it.
//! - `index` is the B-tree of a directory or of a system file.
//! - `cache` keeps the structures of the last operations in memory.
//! - `stage` collects the changes of an operation and writes them in order.
//! - `volume` has the tables of the volume, and makes `$MFT` longer.
//! - `marks` owns the dirty flag and empties `$LogFile`.
//! - `journal` adds the records of the change journal.
//! - `security` finds the security descriptor of a new file, and changes the one of a file.
//! - `extended` changes the extended attributes.
//! - `directory` adds and removes the names of a file.
//! - `reparse` makes links and keeps the indexes of `$Extend`.
//! - `open` and `content` are the open files, and `file` reads and writes them.
//! - `create` describes a new file, and `tree` creates, removes and moves files and
//!   directories.
//! - `attributes` changes the attributes and the streams of a file.
//!
//! # Order of the writes
//!
//! An operation changes copies in memory first, so an error before its first
//! write changes nothing. The writes then go in an order that never gives one
//! cluster to two files. A crash can leave clusters and records that no file
//! uses, and an index with too few or too many entries. The file records still
//! have the names, so a checker can repair the index. The dirty flag tells it to
//! look.
//!
//! # Threads
//!
//! Each operation takes `&self`. One lock protects the metadata of the volume. A
//! write of data does not hold it: it reserves clusters, writes the data, and
//! then records the clusters. `open` tells the rules for an open file.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::memory::{Shared, try_push};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};

use crate::error::{NtfsError, Result};
use crate::file::NtfsFile;
use crate::io::{Read, Seek, SeekFrom, Write};
use crate::ntfs::Ntfs;
use crate::time::NtfsTime;
use crate::usn_journal::UsnReason;

mod attribute;
mod attributes;
mod bitmap;
mod bytes;
mod cache;
mod content;
mod create;
mod directory;
mod extended;
mod file;
mod index;
mod inode;
mod journal;
mod marks;
mod open;
mod reparse;
mod runs;
mod security;
mod stage;
mod tree;
mod volume;

pub use attributes::{NtfsAttributeChange, NtfsStream};
pub use create::{NtfsCreate, NtfsNewKind};
pub use extended::{NtfsEaChange, NtfsEaCondition};
pub use open::{NtfsHandle, NtfsTarget};

use bytes::wide;
use directory::{encode_name, touch};
use index::FILE_NAMES;
use inode::{Inode, record_number};
use marks::Marks;
use open::{Node, Place, Registry};
use volume::{Disk, ROOT_RECORD, Services, Volume};

/// A removed file that is still open. It has no file record.
#[derive(Debug)]
struct Detached {
    number: u64,
    inode: Inode,
}

/// What the lock of the metadata protects.
#[derive(Debug)]
struct Metadata {
    volume: Box<Volume>,
    marks: Marks,
    detached: Vec<Detached>,
    next_detached: u64,
}

/// Changes the files and directories of an NTFS volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// Many threads can use one writer. While an `NtfsWriter` exists, nothing else
/// can write to the volume. Read the metadata with
/// [`inspect`](Self::inspect), which waits for a change that is not complete.
#[derive(Debug)]
pub struct NtfsWriter {
    ntfs: Shared<Ntfs>,
    metadata: Lock<Metadata>,
    /// The open files and directories.
    files: Registry,
    locks: Locks,
    /// See [`changes`](Self::changes).
    changes: AtomicUsize,
}

impl NtfsWriter {
    /// Opens the volume for changes. It writes nothing. `locks` makes the locks
    /// of the volume and of each open file.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Ntfs::new`], and an error if the volume is not
    /// safe to change:
    ///
    /// - [`NtfsError::UnsupportedVersion`] if it is not version 3.0 or 3.1,
    /// - [`NtfsError::VolumeDirty`] if a checker must repair it first,
    /// - [`NtfsError::LogNotClean`] if `$LogFile` has changes that are not on the
    ///   volume,
    /// - [`NtfsError::Hibernated`] if a Windows that sleeps uses it, also after a
    ///   shutdown with fast startup,
    /// - [`NtfsError::NotWritable`] for all other reasons.
    pub fn new<T: Read + Write + Seek>(fs: &mut T, locks: Locks) -> Result<Self> {
        let mut ntfs = Ntfs::new(fs)?;
        if ntfs.size() > fs.seek(SeekFrom::End(0))? {
            return Err(NtfsError::NotWritable {
                reason: "it is larger than its source",
            });
        }
        ntfs.read_upcase_table(fs)?;
        let ntfs = Shared::try_new(ntfs)?;
        let mut volume = Volume::open(fs, ntfs.clone())?;
        let marks = Marks::check(fs, &volume)?;
        volume.check_mirror(fs)?;
        let root = volume.open_index(volume.load_inode(fs, ROOT_RECORD)?, FILE_NAMES)?;
        volume.makes_short_names = volume.has_short_names(fs, &root)?;
        volume.services = find_services(fs, &volume, &root)?;
        if let Some(journal) = volume.services.journal {
            volume.check_journal(fs, journal)?;
        }
        let metadata = Metadata {
            volume,
            marks,
            detached: Vec::new(),
            next_detached: 0,
        };
        Ok(Self {
            ntfs,
            metadata: Lock::new(locks, LockRank::Metadata, metadata)?,
            files: Registry::new()?,
            locks,
            changes: AtomicUsize::new(0),
        })
    }

    /// The layout of the volume. To read the metadata with it, use
    /// [`inspect`](Self::inspect).
    #[must_use]
    pub fn ntfs(&self) -> &Ntfs {
        &self.ntfs
    }

    /// Returns the number of free clusters.
    ///
    /// This includes the clusters of removed files that no handle uses. The next
    /// change frees them.
    #[must_use]
    pub fn free_clusters(&self) -> u64 {
        let metadata = self.metadata.share();
        let mut free = metadata.volume.clusters.available();
        for file in &metadata.detached {
            if !self
                .files
                .is_open(|node| node.place() == Place::Detached(file.number))
            {
                free += file.inode.allocated_clusters();
            }
        }
        free
    }

    /// Runs `read` with the file record of a file, and with the source. No metadata changes
    /// meanwhile, so `read` can list a directory or read the attributes with the methods of
    /// the reader.
    ///
    /// `read` must not call this writer, except for [`unwritten_times`](Self::unwritten_times)
    /// and [`changes`](Self::changes).
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::NotFound`] if the file does not exist or is removed, and the
    /// errors of `read`.
    pub fn inspect<'t, T: Read + Seek, R>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        read: impl FnOnce(&NtfsFile<'_>, &mut T) -> Result<R>,
    ) -> Result<R> {
        let file = file.into();
        let metadata = self.metadata.share();
        let number = match file {
            NtfsTarget::Path(path) => metadata.volume.find_number(fs, path)?,
            NtfsTarget::Handle(handle) => match self.files.get(handle)?.place() {
                Place::Linked(reference) => record_number(reference),
                Place::Detached(_) => return Err(NtfsError::NotFound),
                Place::Closed => return Err(NtfsError::UnknownHandle),
            },
        };
        read(&self.ntfs.file(fs, number)?, fs)
    }

    /// Returns the files whose record does not have the time of their last write yet: the
    /// number of each record, and the time. The record gets it with the next
    /// [`flush`](Self::flush).
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn unwritten_times(&self) -> Result<Vec<(u64, NtfsTime)>> {
        let mut times = Vec::new();
        let mut result = Ok(());
        self.files.for_each(|node| {
            if let (Place::Linked(reference), Some(time)) = (node.place(), node.written()) {
                let time = (record_number(reference), NtfsTime::from(time));
                result = result.and(try_push(&mut times, time));
            }
        });
        result?;
        Ok(times)
    }

    /// Returns a number that is different after each change of the metadata.
    #[must_use]
    pub fn changes(&self) -> usize {
        self.changes.load(Ordering::Acquire)
    }

    /// Writes the times of all writes, and flushes the source.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn flush<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        let mut result = Ok(());
        while let Some(node) = self.files.find(|node| {
            let unfinished = node.unfinished();
            matches!(node.place(), Place::Linked(_))
                && (unfinished.written.is_some() || !unfinished.unlogged.is_empty())
        }) {
            let mut metadata = self.metadata.lock();
            metadata.marks_set(fs)?;
            let completed = metadata.complete(fs, &node, UsnReason::empty());
            result = result.and(completed);
        }
        fs.flush()?;
        result
    }

    /// Ends the changes: it frees the clusters of all removed files, and marks
    /// the volume as clean.
    ///
    /// The handles of removed files become invalid. The volume stays dirty if a
    /// change failed in the middle. A later change marks it as dirty again.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn finish<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        // A write can still use the clusters of a removed file.
        while let Some(node) = self
            .files
            .find(|node| matches!(node.place(), Place::Detached(_)))
        {
            let _data = node.data.lock();
            let mut metadata = self.metadata.lock();
            if let Place::Detached(number) = node.place() {
                node.set_place(Place::Closed);
                metadata.free_stream(fs, number, &node.name);
            }
        }
        match self.flush(fs) {
            // Only the time of a file is lost.
            Ok(()) | Err(NtfsError::DiskFull) => {}
            Err(error) => return Err(error),
        }
        let mut metadata = self.metadata.lock();
        self.sweep(&mut metadata, fs);
        fs.flush()?;
        let Metadata { volume, marks, .. } = &mut *metadata;
        marks.clear(fs, volume)?;
        fs.flush()?;
        Ok(())
    }

    /// Runs one operation that changes the metadata. `publish` tells the open
    /// files about the result when all of it is on the volume.
    fn change<T: Disk, R, P>(
        &self,
        fs: &mut T,
        operation: impl FnOnce(&mut Metadata, &mut T) -> Result<R>,
        publish: impl FnOnce(&mut Metadata, R) -> P,
    ) -> Result<P> {
        let mut metadata = self.metadata.lock();
        metadata.marks_set(fs)?;
        self.sweep(&mut metadata, fs);
        let result = metadata.transact(fs, operation);
        // The guard is still there, so the next reader sees the new number.
        self.changes.fetch_add(1, Ordering::AcqRel);
        let result = result?;
        Ok(publish(&mut metadata, result))
    }

    /// Frees what the files without a handle still have, and ends their records
    /// in the journal.
    fn sweep<T: Disk>(&self, metadata: &mut Metadata, fs: &mut T) {
        while let Some(node) = self.files.take_idle() {
            match node.place() {
                // The next writes show the same error, and the times and the
                // journal are the only loss.
                Place::Linked(_) => {
                    let _ = metadata.complete(fs, &node, UsnReason::CLOSE);
                }
                Place::Detached(number) => {
                    let is_used = self.files.is_open(|other| other.place() == node.place());
                    if !is_used {
                        metadata.free_detached(fs, number);
                    }
                }
                Place::Closed => {}
            }
        }
        let mut index = 0;
        while let Some(file) = metadata.detached.get(index) {
            let number = file.number;
            if self
                .files
                .find(|node| node.place() == Place::Detached(number))
                .is_some()
            {
                index += 1;
            } else {
                metadata.free_detached(fs, number);
            }
        }
    }
}

impl Metadata {
    fn marks_set<T: Disk>(&mut self, fs: &mut T) -> Result<()> {
        self.marks.set(fs, &mut self.volume)
    }

    /// Runs an operation, and writes its changes. An error leaves the volume in
    /// its old state, unless the source fails.
    fn transact<T: Disk, R>(
        &mut self,
        fs: &mut T,
        operation: impl FnOnce(&mut Self, &mut T) -> Result<R>,
    ) -> Result<R> {
        match operation(self, fs) {
            Ok(result) => {
                let committed = self.volume.commit(fs);
                if committed.is_err() {
                    self.marks.keep_dirty();
                }
                committed.map(|()| result)
            }
            Err(error) => {
                self.volume.roll_back();
                Err(error)
            }
        }
    }

    /// Gives the record of an open file the time of its last write, and the
    /// journal the changes that it does not have.
    fn complete<T: Disk>(&mut self, fs: &mut T, node: &Node, end: UsnReason) -> Result<()> {
        let Place::Linked(reference) = node.place() else {
            return Ok(());
        };
        let unfinished = node.unfinished();
        let reasons = unfinished.logged | unfinished.unlogged;
        let result = self.transact(fs, |metadata, fs| {
            let volume = &mut metadata.volume;
            let mut inode = volume.load_reference(fs, reference)?;
            if let Some(time) = unfinished.written {
                touch(&mut inode, time, true);
                volume.time = time;
            }
            let time = volume.time;
            let is_ended = end.is_empty() && unfinished.unlogged.is_empty();
            if !is_ended && !reasons.is_empty() {
                volume.log(fs, &mut inode, reasons | end, time)?;
            }
            volume.store_inode(fs, &mut inode)?;
            volume.update_entries(fs, &inode)
        });
        // A file that cannot get its time must not be tried for ever.
        node.finish(&unfinished, reasons);
        result
    }

    fn free_detached<T: Disk>(&mut self, fs: &mut T, number: u64) {
        let index = self.detached.iter().position(|file| file.number == number);
        if let Some(index) = index {
            let file = self.detached.swap_remove(index);
            self.free(fs, &file.inode);
        }
    }

    /// Frees the clusters of one stream of a removed file.
    fn free_stream<T: Disk>(&mut self, fs: &mut T, number: u64, name: &[u8]) {
        let mut files = self.detached.iter_mut();
        let Some(file) = files.find(|file| file.number == number) else {
            return;
        };
        let inode = Inode::new(number, Vec::new());
        if let Some(stream) = file.inode.remove(attribute::kind::DATA, name) {
            let mut inode = inode;
            // Without memory for the list, the clusters are lost until a check.
            if try_push(&mut inode.attributes, stream).is_err() {
                self.marks.keep_dirty();
                return;
            }
            self.free(fs, &inode);
        }
    }

    fn free<T: Disk>(&mut self, fs: &mut T, inode: &Inode) {
        let result = self.transact(fs, |metadata, _| metadata.volume.free_attributes(inode));
        if result.is_err() {
            // The clusters are lost until a checker frees them.
            self.marks.keep_dirty();
        }
    }
}

/// Finds the system files in `$Extend`.
fn find_services<T: Read + Seek>(
    fs: &mut T,
    volume: &Volume,
    root: &index::Index,
) -> Result<Services> {
    let Some(extend) = volume.find_name(fs, root, &encode_name("$Extend")?)? else {
        return Ok(Services::default());
    };
    let extend = volume.load_reference(fs, extend.reference)?;
    let extend = volume.open_index(extend, FILE_NAMES)?;
    let mut find = |name: &str| -> Result<Option<u64>> {
        let found = volume.find_name(fs, &extend, &encode_name(name)?)?;
        Ok(found.map(|found| record_number(found.reference)))
    };
    Ok(Services {
        object_ids: find("$ObjId")?,
        quota: find("$Quota")?,
        reparse_points: find("$Reparse")?,
        journal: find("$UsnJrnl")?,
    })
}

/// The largest size of a stream.
const MAX_SIZE: u64 = i64::MAX.cast_unsigned();

/// The end of a write of `length` bytes.
fn end_of(offset: u64, length: usize) -> Result<u64> {
    offset
        .checked_add(wide(length))
        .filter(|end| *end <= MAX_SIZE)
        .ok_or(NtfsError::FileTooLarge)
}

#[cfg(test)]
mod tests;
