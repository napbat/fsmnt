//! Runs operations, and brings them to the disk.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use fsmnt_parser_core::sync::Guard;

use super::change::Change;
use super::data::Segment;
use super::journal::Log;
use super::metadata::{Metadata, View};
use super::{ExtWriter, seal_superblock, write_at};
use crate::error::{ExtError, Result};
use crate::io::{Read, Seek, Write};
use crate::orphan::mutator::Sealed;
use crate::time::ExtTimestamp;

/// Why an operation is not done.
enum Failure {
    Error(ExtError),
    /// The running transaction has no space for it.
    Full,
}

impl From<ExtError> for Failure {
    fn from(error: ExtError) -> Self {
        Self::Error(error)
    }
}

impl ExtWriter {
    /// Runs one operation: all of it, or nothing if it fails.
    ///
    /// On a volume with a journal, its blocks stay in memory until the next
    /// commit. `operation` can run more than one time. `done` runs after it, while
    /// no other operation can run.
    pub(super) fn run_then<T: Read + Write + Seek, R>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
        operation: impl Fn(&mut Change<'_>, &mut View<'_, '_, T>) -> Result<R>,
        done: impl Fn(&R, &mut Metadata),
    ) -> Result<R> {
        loop {
            let mut metadata = self.lock_active(fs)?;
            match self.attempt(&mut metadata, fs, time, &operation) {
                Ok(result) => {
                    done(&result, &mut metadata);
                    let is_large = metadata.is_large();
                    drop(metadata);
                    if is_large {
                        match self.commit(fs) {
                            // The operation is done. The next one tries again.
                            Err(ExtError::OutOfMemory) | Ok(_) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    return Ok(result);
                }
                Err(Failure::Full) => {
                    drop(metadata);
                    self.commit(fs)?;
                }
                // The freed blocks of a transaction come back after its end.
                Err(Failure::Error(ExtError::DiskFull)) if metadata.has_waiting_blocks() => {
                    drop(metadata);
                    self.commit(fs)?;
                }
                Err(Failure::Error(error)) => return Err(error),
            }
        }
    }

    /// Runs an operation that can need space. If the volume is full, the blocks
    /// of removed files become free first.
    pub(super) fn run<T: Read + Write + Seek, R>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
        operation: impl Fn(&mut Change<'_>, &mut View<'_, '_, T>) -> Result<R>,
        done: impl Fn(&R, &mut Metadata),
    ) -> Result<R> {
        loop {
            match self.run_then(fs, time, &operation, &done) {
                Err(ExtError::DiskFull | ExtError::NoFreeInodes)
                    if self.release_leftovers(fs, time)? => {}
                result => return result,
            }
        }
    }

    /// Runs an operation that frees blocks, with a smaller limit if the journal
    /// cannot hold it.
    pub(super) fn run_with_limit<T: Read + Write + Seek, R>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
        operation: impl Fn(&mut Change<'_>, &mut View<'_, '_, T>, u32) -> Result<R>,
        done: impl Fn(&R, &mut Metadata),
    ) -> Result<R> {
        loop {
            let limit = self.metadata.share().cut_blocks;
            let limited = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
                operation(change, view, limit)
            };
            match self.run_then(fs, time, limited, &done) {
                Err(ExtError::JournalTooSmall) if limit > 1 => {
                    self.metadata.lock().cut_blocks = limit / 2;
                }
                result => return result,
            }
        }
    }

    /// Runs `operation`, and keeps its result. It is not part of its caller, so that the
    /// blocks of an operation with several changes do not add up on the stack.
    #[inline(never)]
    fn attempt<T: Read + Write + Seek, R>(
        &self,
        metadata: &mut Metadata,
        fs: &mut T,
        time: ExtTimestamp,
        operation: &impl Fn(&mut Change<'_>, &mut View<'_, '_, T>) -> Result<R>,
    ) -> core::result::Result<R, Failure> {
        let mut change = self.new_change(metadata, time)?;
        let mut view = View::new(fs, metadata);
        let result = operation(&mut change, &mut view)?;
        let (sealed, orphans) = change.seal(&mut view)?;
        let mut inodes = Vec::new();
        inodes
            .try_reserve(sealed.inodes.len())
            .map_err(ExtError::from)?;
        inodes.extend_from_slice(&sealed.inodes);
        if self.log.is_some() {
            if !metadata.merge(sealed, orphans, time)? {
                return Err(Failure::Full);
            }
        } else {
            self.write_stages(metadata, fs, sealed, orphans)?;
        }
        self.forget_maps(&inodes);
        Ok(result)
    }

    pub(super) fn new_change<'a>(
        &'a self,
        metadata: &'a Metadata,
        time: ExtTimestamp,
    ) -> Result<Change<'a>> {
        let volume = metadata.volume(&self.ext, &self.system);
        Change::new(volume, self.log.is_some(), &metadata.orphans, time)
    }

    /// Writes an operation to a volume without a journal.
    fn write_stages<T: Write + Seek>(
        &self,
        metadata: &mut Metadata,
        fs: &mut T,
        mut sealed: Sealed,
        orphans: Vec<u32>,
    ) -> Result<()> {
        let block_size = u64::from(self.ext.block_size());
        let superblock = sealed.superblock.take();
        let stages = core::mem::take(&mut sealed.stages);
        let mut write = || -> Result<()> {
            for (number, stage) in stages.iter().enumerate() {
                // The stage before this one and the data must arrive first. The first
                // stage does not depend on the last one of another operation, and marks
                // do not depend on the data.
                let needs_data = number > 0 || !sealed.starts_with_marks;
                let has_data = needs_data && self.has_new_data.swap(false, Ordering::AcqRel);
                if number > 0 || has_data {
                    fs.flush()?;
                }
                for (block, content) in stage {
                    write_at(fs, block * block_size, content)?;
                }
            }
            if let Some(content) = &superblock {
                write_at(fs, self.ext.superblock_host().0 * block_size, content)?;
            }
            if !sealed.freed.is_empty() {
                // The next operation can store data in these blocks.
                fs.flush()?;
            }
            Ok(())
        };
        if let Err(error) = write() {
            // Some of the writes can be on the disk.
            metadata.stopped = true;
            return Err(error);
        }
        metadata.apply(superblock, sealed.groups, orphans);
        Ok(())
    }

    /// Has the metadata alone, and makes sure that the superblock states that
    /// the volume is in use.
    pub(super) fn lock_active<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
    ) -> Result<Guard<'_, Metadata>> {
        loop {
            let metadata = self.metadata.lock();
            metadata.check_running()?;
            if metadata.active {
                return Ok(metadata);
            }
            drop(metadata);
            self.activate(fs)?;
        }
    }

    /// Marks the volume as in use, before the first change.
    fn activate<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        let mut log = self.log.as_ref().map(|log| log.lock());
        let mut metadata = self.metadata.lock();
        metadata.check_running()?;
        if metadata.active {
            return Ok(());
        }
        if log.is_some() {
            metadata.set_recover(true);
        } else {
            metadata.set_closed(false);
        }
        let mut write = || -> Result<()> {
            self.write_superblock(&mut metadata, fs)?;
            fs.flush()?;
            if let Some(log) = &mut log {
                log.start(fs)?;
            }
            Ok(())
        };
        let result = write();
        metadata.stopped = result.is_err();
        metadata.active = result.is_ok();
        result
    }

    /// Writes the superblock without the journal.
    fn write_superblock<T: Write + Seek>(&self, metadata: &mut Metadata, fs: &mut T) -> Result<()> {
        seal_superblock(&self.ext, metadata.superblock_mut());
        let (place, bytes) = metadata.superblock();
        write_at(fs, place, bytes)
    }

    /// Brings all operations that have ended to the disk.
    ///
    /// On a volume with a journal, the other operations become one transaction,
    /// which a crash leaves as a whole or not at all. Calls that come at the same
    /// time share one transaction. On a volume without a journal, each operation
    /// is on its way to the disk at its end, and this flushes the source.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails, or [`ExtError::WriterStopped`] after
    /// an earlier failed write.
    pub fn sync<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        if !self.commit(fs)? {
            fs.flush()?;
        }
        Ok(())
    }

    /// Ends the transactions that exist now. Returns `false` if there was none.
    pub(super) fn commit<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<bool> {
        let Some(log) = &self.log else {
            self.metadata.share().check_running()?;
            return Ok(false);
        };
        let wanted = {
            let metadata = self.metadata.share();
            metadata.check_running()?;
            if !metadata.has_changes() && metadata.committing.is_none() {
                return Ok(false);
            }
            metadata.running.number - u64::from(!metadata.has_changes())
        };
        let mut log = log.lock();
        if log.committed < wanted {
            self.commit_running(fs, &mut log)?;
        }
        // Another thread can have failed to end it.
        self.metadata.share().check_running()?;
        Ok(true)
    }

    /// Writes the running transaction to the journal and to its places. Other
    /// operations go on in the next one.
    fn commit_running<T: Read + Write + Seek>(&self, fs: &mut T, log: &mut Log) -> Result<()> {
        let started = {
            let mut metadata = self.metadata.lock();
            metadata.check_running()?;
            metadata.start_commit()?
        };
        let Some((shared, revokes)) = started else {
            return Ok(());
        };
        let Some(transaction) = shared.get() else {
            return Ok(());
        };
        let blocks = transaction.blocks.as_slice();
        let mut write = || -> Result<bool> {
            let restarted = log.append(fs, blocks, &revokes, transaction.time)?;
            let block_size = u64::from(self.ext.block_size());
            for (block, content) in blocks {
                write_at(fs, block * block_size, content)?;
            }
            Ok(restarted)
        };
        let result = write();
        let mut metadata = self.metadata.lock();
        match result {
            Ok(restarted) => metadata.end_commit(&revokes, restarted),
            Err(error) => {
                // A part of the transaction can be on the disk.
                metadata.stopped = true;
                return Err(error);
            }
        }
        log.committed = transaction.number;
        Ok(())
    }

    /// Makes sure that nothing writes old content to a range of blocks later: no
    /// commit, and no replay of the journal.
    ///
    /// The caller makes sure that no operation changes these blocks through the
    /// journal now.
    pub(super) fn settle<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        start: u64,
        count: u64,
    ) -> Result<()> {
        let Some(log) = &self.log else {
            return Ok(());
        };
        if !self.metadata.share().is_logged(start, count) {
            return Ok(());
        }
        let mut log = log.lock();
        self.commit_running(fs, &mut log)?;
        let result = log.restart(fs);
        let mut metadata = self.metadata.lock();
        metadata.logged.clear();
        metadata.stopped |= result.is_err();
        result
    }

    /// Brings all operations to the disk, ends the journal, and marks the volume
    /// as clean. The next change marks it as in use again.
    ///
    /// On a volume without a journal, the volume stays marked as in use while
    /// a handle of a removed file exists.
    ///
    /// # Errors
    ///
    /// See [`sync`](Self::sync).
    pub fn flush<T: Read + Write + Seek>(&self, fs: &mut T) -> Result<()> {
        let mut log = self.log.as_ref().map(|log| log.lock());
        let mut metadata = loop {
            if let Some(log) = &mut log {
                self.commit_running(fs, log)?;
            }
            let metadata = self.metadata.lock();
            metadata.check_running()?;
            // Another operation can have ended in between.
            if !metadata.has_changes() {
                break metadata;
            }
        };
        let must_stay = log.is_none() && (self.was_dirty || self.has_removed_files());
        if !metadata.active || must_stay {
            return Ok(fs.flush()?);
        }
        let mut write = || -> Result<()> {
            if let Some(log) = &mut log {
                log.stop(fs)?;
                metadata.set_recover(false);
                metadata.logged.clear();
            } else {
                fs.flush()?;
                metadata.set_closed(true);
            }
            self.write_superblock(&mut metadata, fs)?;
            Ok(fs.flush()?)
        };
        let result = write();
        metadata.active = false;
        metadata.stopped = result.is_err();
        result
    }

    /// Ends the changes: it frees all removed files, and marks the volume as clean.
    ///
    /// The handles of removed files become invalid. A volume without a journal stays
    /// dirty if it was dirty before. `time` becomes the time of the deletions.
    ///
    /// # Errors
    ///
    /// See [`sync`](Self::sync).
    pub fn finish<T: Read + Write + Seek>(&mut self, fs: &mut T, time: ExtTimestamp) -> Result<()> {
        while let Some(number) = self.take_removed() {
            let result = self.free_inode(fs, number, time, None);
            self.end_leftover(number, result.is_ok());
            result?;
        }
        self.flush(fs)
    }

    /// Keeps free blocks for data that is not on the disk yet. `find` returns the
    /// parts of the write, and no other request gets their new blocks until the
    /// drop of the result.
    pub(super) fn reserve<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
        find: impl Fn(&mut Change<'_>, &mut View<'_, '_, T>) -> Result<Vec<Segment>>,
    ) -> Result<Reservation<'_>> {
        let mut metadata = self.lock_active(fs)?;
        let mut change = self.new_change(&metadata, time)?;
        // The change only finds the blocks, and its other effects go away.
        let segments = find(&mut change, &mut View::new(fs, &*metadata))?;
        drop(change);
        metadata.reserved.try_reserve(segments.len())?;
        metadata
            .reserved
            .extend(segments.iter().filter_map(Segment::new_blocks));
        Ok(Reservation {
            writer: self,
            segments,
        })
    }
}

/// The parts of a write with reserved blocks. After the drop, a block is free
/// again if no file got it.
pub(super) struct Reservation<'w> {
    writer: &'w ExtWriter,
    pub(super) segments: Vec<Segment>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // A write that ends well does this with its change.
        if self
            .segments
            .iter()
            .any(|segment| segment.new_blocks().is_some())
        {
            self.writer.metadata.lock().unreserve(&self.segments);
        }
    }
}
