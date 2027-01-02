//! Writes of the data of open files.
//!
//! Nobody has the lock of the metadata while data goes to the disk. A write into
//! blocks of the file goes to its place. Another write reserves blocks first. The
//! file gets them, and its new size, only after they have their data. So a crash
//! or a failure in between leaves the file as it was.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use fsmnt_parser_core::memory::{try_push, try_zeroed};

use super::change::Change;
use super::file::{ExtHandle, FileMap, Node};
use super::inode::size_limit;
use super::metadata::View;
use super::{ExtWriter, WRITE_BYTES, read_at, write_at};
use crate::error::{ExtError, Result};
use crate::inode::InodeFlags;
use crate::io::{Read, Seek, Write};
use crate::orphan::mapping::{MAX_RUN, MappedRun, block_limit};
use crate::time::ExtTimestamp;

/// What a file has for a part of a write.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Space {
    /// Blocks with data.
    Written,
    /// Blocks that read as zeros until the change.
    Unwritten,
    /// Reserved blocks that the file gets with the change.
    New,
}

/// A part of a write whose blocks are next to each other on the volume.
#[derive(Clone, Copy)]
pub(super) struct Segment {
    logical: u32,
    count: u32,
    physical: u64,
    space: Space,
}

impl Segment {
    /// The blocks that the file does not have yet: the first one and the count.
    pub(super) fn new_blocks(&self) -> Option<(u64, u64)> {
        (self.space == Space::New).then_some((self.physical, self.count.into()))
    }
}

/// The logical blocks of a write: the first one and the one after the last.
#[derive(Clone, Copy)]
struct Blocks {
    first: u32,
    end: u64,
}

impl ExtWriter {
    /// Writes `data` to an open file at `offset`, and returns the number of
    /// bytes. It is smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end leaves a hole, which reads as zeros. New blocks
    /// are part of the file only after all their data is on the disk. Data that
    /// replaces old data goes to the same place, so a crash can leave a part of
    /// it. `time` becomes the time of the change.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::DiskFull`] if the file cannot grow,
    /// [`ExtError::ReadOnlyInode`] for a file that is encrypted, verified or
    /// immutable, and an error if the handle is not an open file of this volume
    /// or if a write fails.
    pub fn write<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        offset: u64,
        data: &[u8],
        time: ExtTimestamp,
    ) -> Result<usize> {
        let node = self.node(handle)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ExtError::FileTooLarge)?;
        let mut done = 0;
        while done < data.len() {
            let part = &data[done..data.len().min(done + WRITE_BYTES)];
            let position = offset + done as u64;
            match self.write_part(fs, node, position, part, end, time) {
                Ok(count) => done += count,
                Err(ExtError::DiskFull) if self.make_space(fs, time)? => {}
                Err(ExtError::DiskFull) if done > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(done)
    }

    /// Frees blocks that no file has any more. Returns `false` if there is none.
    fn make_space<T: Read + Write + Seek>(&self, fs: &mut T, time: ExtTimestamp) -> Result<bool> {
        let freed = self.release_leftovers(fs, time)?;
        let waits = self.metadata.share().has_waiting_blocks();
        if waits {
            self.commit(fs)?;
        }
        Ok(freed || waits)
    }

    /// Checks that the data of a file can change, and returns the way to it.
    /// `end` is the new end of the file, if it is larger.
    fn writable_map<T: Read + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        end: u64,
        appends: impl FnOnce(u64) -> bool,
    ) -> Result<FileMap> {
        let map = self.present_map(fs, node)?;
        let flags = map.mapping.flags;
        let refuse = |reason| {
            Err(ExtError::ReadOnlyInode {
                inode: node.inode,
                reason,
            })
        };
        if flags.contains(InodeFlags::ENCRYPT_FL) {
            return refuse("its data is encrypted");
        }
        if flags.contains(InodeFlags::VERITY_FL) {
            return refuse("its data has a signature");
        }
        if flags.contains(InodeFlags::IMMUTABLE_FL)
            || flags.contains(InodeFlags::APPEND_FL) && !appends(map.size)
        {
            return refuse("it is immutable");
        }
        if flags.intersects(InodeFlags::EA_INODE_FL | InodeFlags::COMPRBLK_FL) {
            return refuse("its data has another format");
        }
        // Inline data moves to blocks, and can use extents then.
        let flags = if map.is_inline() && self.ext.has_extents() {
            flags | InodeFlags::EXTENTS_FL
        } else {
            flags
        };
        if end > size_limit(&self.ext, flags) {
            return Err(ExtError::FileTooLarge);
        }
        Ok(map)
    }

    /// Writes the start of `data`, as much as fits.
    fn write_part<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        offset: u64,
        data: &[u8],
        end: u64,
        time: ExtTimestamp,
    ) -> Result<usize> {
        loop {
            let shared = node.data.share();
            let map = self.writable_map(fs, node, end, |size| offset >= size)?;
            if map.is_inline() {
                drop(shared);
                self.unpack(fs, node, time)?;
                continue;
            }
            if self.write_in_place(fs, node, &map, offset, data, time)? {
                return Ok(data.len());
            }
            let _growth = node.growth.lock();
            let mut count = data.len();
            loop {
                match self.write_new(fs, node, offset, &data[..count], time) {
                    Err(ExtError::DiskFull | ExtError::JournalTooSmall) if count > 1 => {
                        // The blocks of the map can need space too.
                        count /= 2;
                    }
                    result => return result,
                }
            }
        }
    }

    /// Moves inline data to a block.
    fn unpack<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        time: ExtTimestamp,
    ) -> Result<()> {
        let _data = node.data.lock();
        let unpack = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            change.unpack_file(view, node.inode)
        };
        self.run(fs, time, unpack, |(), _| {})
    }

    fn blocks(&self, offset: u64, length: usize) -> Result<Blocks> {
        let block_size = u64::from(self.ext.block_size());
        Ok(Blocks {
            first: u32::try_from(offset / block_size).map_err(|_| ExtError::FileTooLarge)?,
            end: (offset + length as u64).div_ceil(block_size),
        })
    }

    /// Writes data if the file has all the blocks for it. Returns `false` if it
    /// has not, before the first write.
    fn write_in_place<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        map: &FileMap,
        offset: u64,
        data: &[u8],
        time: ExtTimestamp,
    ) -> Result<bool> {
        if offset + data.len() as u64 > map.size {
            return Ok(false);
        }
        let blocks = self.blocks(offset, data.len())?;
        let mut segments = Vec::new();
        {
            let metadata = self.metadata.share();
            let mut change = self.new_change(&metadata, time)?;
            let mut view = View::new(fs, &*metadata);
            let mut logical = blocks.first;
            while u64::from(logical) < blocks.end {
                let run = change.find_run(&mut view, node.inode, logical)?;
                let Some(segment) = written(run, logical, blocks.end) else {
                    return Ok(false);
                };
                try_push(&mut segments, segment)?;
                logical = logical.saturating_add(segment.count);
            }
        }
        self.write_segments(fs, &segments, offset, data)?;
        if is_recent(map.modified, time) {
            return Ok(true);
        }
        let touch = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            change.touch(view, node.inode, true)
        };
        self.run(fs, time, touch, |(), _| {})?;
        Ok(true)
    }

    /// Writes data to a file that grows or has holes. Returns the number of bytes
    /// that fit.
    ///
    /// The caller has the lock for the growth of the file, so the map changes only
    /// here.
    fn write_new<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        offset: u64,
        data: &[u8],
        time: ExtTimestamp,
    ) -> Result<usize> {
        let map = self.present_map(fs, node)?;
        if offset > map.size {
            self.clear_tail(fs, node, map.size, offset, time)?;
        }
        let blocks = self.blocks(offset, data.len())?;
        let limit = block_limit(map.mapping.flags);
        let find = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            let segments = change.find_space(view, node.inode, blocks, limit)?;
            let has = |space| segments.iter().any(|segment| segment.space == space);
            if has(Space::Written) && (has(Space::New) || has(Space::Unwritten)) {
                // The map can need blocks too. Without them, the write must fail
                // before it replaces old data. This change goes away.
                change.map_segments(view, node.inode, &segments)?;
            }
            Ok(segments)
        };
        let mut reserved = self.reserve(fs, time, find)?;
        let segments = &reserved.segments;
        let Some(last) = segments.last() else {
            return Err(ExtError::DiskFull);
        };
        let block_size = u64::from(self.ext.block_size());
        let fits = (u64::from(last.logical) + u64::from(last.count)) * block_size - offset;
        let count = usize::try_from(fits).map_or(data.len(), |fits| fits.min(data.len()));
        self.write_segments(fs, segments, offset, &data[..count])?;
        let end = offset + count as u64;
        let add = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            change.add_segments(view, node.inode, segments, end)
        };
        self.run(fs, time, add, |(), metadata| metadata.unreserve(segments))?;
        // The file has the blocks now.
        reserved.segments.clear();
        Ok(count)
    }

    /// Writes `data` to the blocks of its segments. New blocks get zeros around
    /// it.
    fn write_segments<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        segments: &[Segment],
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let block_size = u64::from(self.ext.block_size());
        let mut done = 0;
        for segment in segments {
            let position = offset + done as u64;
            let skip = self.offset_in_block(position);
            let bytes = u64::from(segment.count) * block_size - skip as u64;
            let rest = &data[done..];
            let length = usize::try_from(bytes).map_or(rest.len(), |bytes| bytes.min(rest.len()));
            let part = &rest[..length];
            self.settle(fs, segment.physical, segment.count.into())?;
            let place = segment.physical * block_size;
            if segment.space == Space::Written {
                write_at(fs, place + skip as u64, part)?;
            } else {
                self.write_new_blocks(fs, place, skip, part)?;
                self.has_new_data.store(true, Ordering::Release);
            }
            done += length;
        }
        Ok(())
    }

    /// Writes whole blocks from the byte `start` of the volume: `data` from the
    /// byte `skip`, and zeros around it.
    fn write_new_blocks<T: Write + Seek>(
        &self,
        fs: &mut T,
        start: u64,
        skip: usize,
        data: &[u8],
    ) -> Result<()> {
        let block_size = self.ext.block_size() as usize;
        let end = skip + data.len();
        let mut done = 0;
        // The first and the last block can have zeros, and the rest goes in one
        // piece.
        while done < data.len() {
            let position = skip + done;
            let in_block = position % block_size;
            if in_block == 0 && end - position >= block_size {
                let length = (end - position) / block_size * block_size;
                write_at(fs, start + position as u64, &data[done..done + length])?;
                done += length;
                continue;
            }
            let length = (block_size - in_block).min(data.len() - done);
            let mut block = try_zeroed(block_size)?;
            block[in_block..in_block + length].copy_from_slice(&data[done..done + length]);
            write_at(fs, start + (position - in_block) as u64, &block)?;
            done += length;
        }
        Ok(())
    }

    /// Fills the block at the end of the file with zeros, up to the byte `to`.
    ///
    /// The bytes after the end are not part of the file yet, so this is not a
    /// change that a crash can show.
    fn clear_tail<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        size: u64,
        to: u64,
        time: ExtTimestamp,
    ) -> Result<()> {
        let start = self.offset_in_block(size);
        if start == 0 {
            return Ok(());
        }
        let blocks = self.blocks(size, 1)?;
        let run = {
            let metadata = self.metadata.share();
            let mut view = View::new(fs, &*metadata);
            self.new_change(&metadata, time)?
                .find_run(&mut view, node.inode, blocks.first)?
        };
        let Some(segment) = written(run, blocks.first, blocks.end) else {
            return Ok(());
        };
        self.settle(fs, segment.physical, 1)?;
        let block_size = self.ext.block_size() as usize;
        let length = usize::try_from(to - size).unwrap_or(usize::MAX);
        let end = block_size.min(start.saturating_add(length));
        let place = segment.physical * block_size as u64 + start as u64;
        let mut bytes = try_zeroed(end - start)?;
        read_at(fs, place, &mut bytes)?;
        if bytes.iter().any(|&byte| byte != 0) {
            bytes.fill(0);
            write_at(fs, place, &bytes)?;
        }
        Ok(())
    }

    /// Cuts an open file to `size` bytes, or extends it with a hole.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        size: u64,
        time: ExtTimestamp,
    ) -> Result<()> {
        let node = self.node(handle)?;
        let number = node.inode;
        // Nobody reads or writes the blocks that become free.
        let _data = node.data.lock();
        let map = self.writable_map(fs, node, size, |old| old == size)?;
        if map.is_inline() {
            let unpack = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
                change.unpack_file(view, number)
            };
            self.run(fs, time, unpack, |(), _| {})?;
        }
        if size >= map.size {
            self.clear_tail(fs, node, map.size, size, time)?;
            let grow = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
                change.set_file_size(view, number, size)
            };
            return self.run(fs, time, grow, |(), _| {});
        }
        let keep = size.div_ceil(self.ext.block_size().into());
        let cut = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, limit| {
            change.set_file_size(view, number, size)?;
            change.mutator.barrier()?;
            change.clear_last_block(view, number, size)?;
            let more = change.cut(view, number, keep, limit)?;
            if more {
                change.add_orphan(view, number)?;
            }
            Ok(more)
        };
        let mut more = self.run_with_limit(fs, time, cut, |_, _| {})?;
        while more {
            let cut = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, limit| {
                let more = change.cut(view, number, keep, limit)?;
                if !more && change.inode(view, number)?.links_count() > 0 {
                    change.remove_orphan(view, number)?;
                }
                Ok(more)
            };
            more = self.run_with_limit(fs, time, cut, |_, _| {})?;
        }
        Ok(())
    }
}

/// Whether the stored time of the last change is good enough. Linux also keeps a time
/// for some milliseconds, so that not each write changes the inode.
fn is_recent(stored: ExtTimestamp, now: ExtTimestamp) -> bool {
    const STEP: i128 = 4_000_000;

    let count = |time: ExtTimestamp| {
        i128::from(time.seconds) * 1_000_000_000 + i128::from(time.nanoseconds)
    };
    (0..STEP).contains(&(count(now) - count(stored)))
}

/// Returns the part of a run with data up to the logical block `end`, or `None`
/// if the run has none.
fn written(run: MappedRun, logical: u32, end: u64) -> Option<Segment> {
    let MappedRun::Mapped {
        physical,
        len,
        unwritten: false,
    } = run
    else {
        return None;
    };
    Some(Segment {
        logical,
        count: shorten(len, logical, end),
        physical,
        space: Space::Written,
    })
}

/// The number of blocks of a run before the logical block `end`.
fn shorten(len: u32, logical: u32, end: u64) -> u32 {
    let left = end.saturating_sub(logical.into());
    u32::try_from(left).map_or(len, |left| left.min(len))
}

impl Change<'_> {
    /// Finds the blocks for a write, and free ones for its holes. Returns fewer
    /// blocks if the volume is full.
    fn find_space<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        blocks: Blocks,
        limit: u64,
    ) -> Result<Vec<Segment>> {
        let mut segments = Vec::new();
        let mut goal = None;
        let mut logical = blocks.first;
        while u64::from(logical) < blocks.end {
            let run = self.find_run(fs, number, logical)?;
            let segment = if let Some(segment) = written(run, logical, blocks.end) {
                segment
            } else if let MappedRun::Mapped { physical, len, .. } = run {
                Segment {
                    logical,
                    count: shorten(len, logical, blocks.end).min(MAX_RUN),
                    physical,
                    space: Space::Unwritten,
                }
            } else {
                let len = match run {
                    MappedRun::Hole { len } | MappedRun::Mapped { len, .. } => len,
                };
                let start = match goal {
                    Some(goal) => goal,
                    None => self.goal(fs, number, logical)?,
                };
                let want = shorten(len, logical, blocks.end).min(MAX_RUN);
                match self.mutator.allocate_run(fs, start, want, limit) {
                    Ok((physical, count)) => Segment {
                        logical,
                        count,
                        physical,
                        space: Space::New,
                    },
                    Err(error) => match error.into() {
                        ExtError::DiskFull => break,
                        error => return Err(error),
                    },
                }
            };
            goal = Some(segment.physical + u64::from(segment.count));
            try_push(&mut segments, segment)?;
            logical = logical.saturating_add(segment.count);
        }
        Ok(segments)
    }

    /// The place for a new block: after the block before it, or near the inode.
    fn goal<T: Read + Seek>(&mut self, fs: &mut T, number: u32, logical: u32) -> Result<u64> {
        if let Some(before) = logical.checked_sub(1)
            && let MappedRun::Mapped { physical, .. } = self.find_run(fs, number, before)?
        {
            return Ok(physical + 1);
        }
        Ok(self.first_goal(number))
    }

    /// Gives a file its new blocks, which have their data, and its new end.
    fn add_segments<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        segments: &[Segment],
        end: u64,
    ) -> Result<()> {
        self.count_blocks(fs, number, |change, fs| {
            for (block, count) in segments.iter().filter_map(Segment::new_blocks) {
                let count = u32::try_from(count).map_err(|_| ExtError::FileTooLarge)?;
                change
                    .mutator
                    .mark_block_range_allocated(fs, block, count)?;
            }
            change.map_segments(fs, number, segments)
        })?;
        let size = self.inode(fs, number)?.size();
        self.set_file_size(fs, number, size.max(end))
    }

    /// Puts new blocks into the map of a file.
    fn map_segments<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        segments: &[Segment],
    ) -> Result<()> {
        for segment in segments {
            if segment.space != Space::Written {
                let run = (segment.logical, segment.physical, segment.count);
                self.map_run(fs, number, run)?;
            }
        }
        Ok(())
    }

    /// Fills the last block of a shorter file with zeros from `size`.
    ///
    /// It goes through the journal, because a crash before the end of the change
    /// must leave the old data.
    fn clear_last_block<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        size: u64,
    ) -> Result<()> {
        let block_size = u64::from(self.ext.block_size());
        let start = self.offset_in_block(size);
        if start == 0 {
            return Ok(());
        }
        let logical = u32::try_from(size / block_size).map_err(|_| ExtError::FileTooLarge)?;
        let run = self.find_run(fs, number, logical)?;
        let Some(segment) = written(run, logical, u64::from(logical) + 1) else {
            return Ok(());
        };
        let bytes = self.read_block(fs, segment.physical)?;
        if bytes[start..].iter().any(|&byte| byte != 0) {
            self.mutator
                .patch_file_block(fs, segment.physical, |bytes| bytes[start..].fill(0))?;
        }
        Ok(())
    }
}
