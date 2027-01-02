//! Writes of the data of open files.
//!
//! A write takes new space, writes its data there, and then gives the space to the
//! file in one operation. Nobody has the lock of the metadata while the data goes to
//! the devices. So a crash or a failure in between leaves the file as it was.
//!
//! A file with the flag `nodatacow`, and space that a file has without data, get their
//! data in place, as in Linux. Such a write can be there in part after a crash.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_zeroed};
use fsmnt_parser_core::sync::{Guard, SharedGuard};
use zerocopy::U64;

use super::commit::Need;
use super::extents::{FileId, INLINE_HEADER, Placed, user_of};
use super::file::{BtrfsHandle, Node, check_data};
use super::inode::{check_links, flags};
use super::layout::ITEM;
use super::refs::Target;
use super::space::{Extent, UseGuard};
use super::state::{Change, View};
use super::{BtrfsWriter, WRITE_BYTES, check_writable};
use crate::chunk::content;
use crate::io::{ReadAt, WriteAt};
use crate::item::{Compression, ExtentKind};
use crate::{BtrfsError, BtrfsTimestamp, Result};

/// The largest file that has its data in the tree, as in Linux.
const INLINE_BYTES: usize = 2048;
/// The largest size of a file.
const LARGEST_FILE: u64 = i64::MAX.cast_unsigned();

/// The flags of a file whose data changes in place.
const IN_PLACE: u64 = flags::NO_DATA_COW | flags::NO_DATA_SUM;

/// How the lock of an open file is held.
enum DataGuard<'a> {
    Shared { _guard: SharedGuard<'a, ()> },
    Alone { _guard: Guard<'a, ()> },
}

/// What a write needs to know about a file.
#[derive(Clone, Copy)]
struct FileState {
    size: u64,
    flags: u64,
    /// Whether the data is in the tree.
    is_inline: bool,
    /// Whether the file has no extent at all.
    is_empty: bool,
}

/// A part of a write, and what the file has there.
#[derive(Clone, Copy)]
struct Segment {
    placed: Placed,
    space: SegmentSpace,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegmentSpace {
    /// Space that the file gets after the write.
    New,
    /// Space of the file without data.
    Unwritten,
    /// Space of the file whose data changes in place.
    Written,
}

/// Whole sectors of a file with new data.
struct Sectors<'d> {
    /// The offset in the file.
    start: u64,
    /// The first and the last sector, if the write has only a part of them.
    head: Vec<u8>,
    middle: &'d [u8],
    tail: Vec<u8>,
}

impl Sectors<'_> {
    fn len(&self) -> usize {
        self.head.len() + self.middle.len() + self.tail.len()
    }

    /// Calls `visit` with the parts of the bytes from `first` to `end`.
    fn for_each(
        &self,
        first: usize,
        end: usize,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut start = 0;
        for part in [&self.head, self.middle, &self.tail] {
            let (from, to) = (first.max(start), end.min(start + part.len()));
            if from < to {
                visit(&part[from - start..to - start])?;
            }
            start += part.len();
        }
        Ok(())
    }
}

/// The space for a write. After the drop, new space is free again if no file got it.
struct Reservation<'w, R: ReadAt + WriteAt> {
    writer: &'w BtrfsWriter<R>,
    segments: Vec<Segment>,
    /// Keeps the space of the file that changes in place.
    _user: UseGuard<'w>,
    is_used: bool,
}

impl<R: ReadAt + WriteAt> Drop for Reservation<'_, R> {
    fn drop(&mut self) {
        let has_new = |segment: &Segment| segment.space == SegmentSpace::New;
        if self.is_used || !self.segments.iter().any(has_new) {
            return;
        }
        let mut metadata = self.writer.metadata.lock();
        for segment in self.segments.iter().filter(|segment| has_new(segment)) {
            let Extent { logical, length } = segment.placed.extent;
            metadata.space.give(logical, length);
        }
    }
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Writes `data` to an open file at `offset`, and returns the number of bytes. It is
    /// smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end leaves a hole, which reads as zeros. Each part of 16 MiB is
    /// in the file completely or not at all, also after a crash, unless the file has the
    /// flag `nodatacow`. The new data has no compression. `time` becomes the time of the
    /// change.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::DiskFull`] if the volume has no space,
    /// [`BtrfsError::ReadOnlyInode`] for a file that is verified or immutable,
    /// [`BtrfsError::ReadOnlySubvolume`], and an error if the handle is not an open file
    /// of this volume or if a device fails.
    pub fn write(
        &self,
        handle: &BtrfsHandle,
        offset: u64,
        data: &[u8],
        time: BtrfsTimestamp,
    ) -> Result<usize> {
        let node = self.node(handle)?;
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= LARGEST_FILE)
            .ok_or(BtrfsError::FileTooLarge { size: offset })?;
        let geometry = &self.volume.geometry;
        let mut done = 0;
        while done < data.len() {
            let position = offset + done as u64;
            let part_end = geometry.sector_start(position + WRITE_BYTES).min(end);
            let length = usize::try_from(part_end - position).unwrap_or(usize::MAX);
            let part = &data[done..done + length.min(data.len() - done)];
            let write = || self.write_part(node, position, part, time);
            match self.with_space(time, Need::Data, write) {
                Ok(count) => done += count,
                Err(BtrfsError::DiskFull) if done > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(done)
    }

    /// Writes the start of `data`, as much as fits.
    #[inline(never)]
    fn write_part(
        &self,
        node: &Node,
        offset: u64,
        data: &[u8],
        time: BtrfsTimestamp,
    ) -> Result<usize> {
        let end = offset + data.len() as u64;
        let is_aligned = |offset: u64| self.volume.geometry.in_sector(offset) == 0;
        let mut is_alone = !is_aligned(offset) || !is_aligned(end);
        let (_guard, mut state) = loop {
            let guard = if is_alone {
                DataGuard::Alone {
                    _guard: node.data.lock(),
                }
            } else {
                DataGuard::Shared {
                    _guard: node.data.share(),
                }
            };
            let state = self.file_state(node.file, |size| offset >= size)?;
            let needs_old_data = state.is_inline
                || offset > state.size && !is_aligned(state.size)
                || state.flags & flags::PREALLOCATED != 0;
            if is_alone || !needs_old_data {
                break (guard, state);
            }
            is_alone = true;
        };
        if let Some(size) = self.inline_size(&state, state.size.max(end)) {
            self.write_inline(node.file, size, offset, data, time)?;
            return Ok(data.len());
        }
        if state.is_inline {
            self.unpack(node.file, &state, time)?;
            state.is_inline = false;
        }
        if offset > state.size {
            self.clear_tail(node.file, &state, time)?;
        }
        let sectors = self.make_sectors(node.file, offset, data)?;
        let written = self.write_sectors(node.file, &state, &sectors, Some(end), time)?;
        // The sectors of the write begin before its first byte.
        let skipped = self.volume.geometry.in_sector(offset);
        Ok((written - skipped.min(written)).min(data.len()))
    }

    /// Checks that the data of a file can change.
    #[inline(never)]
    fn file_state(&self, file: FileId, appends: impl FnOnce(u64) -> bool) -> Result<FileState> {
        let metadata = self.metadata.share();
        let view = metadata.view(&self.volume);
        check_writable(view, file)?;
        let root = view.root(file.tree)?;
        let raw = view.raw_inode(&root, file.inode)?;
        check_data(&raw)?;
        let (size, inode_flags) = (raw.size.get(), raw.flags.get());
        if super::inode::file_type(&raw).is_symbolic_link() {
            return Err(BtrfsError::NotAFile);
        }
        if inode_flags & flags::VERITY != 0 {
            return Err(BtrfsError::ReadOnlyInode {
                reason: "its data has a signature",
            });
        }
        if inode_flags & flags::APPEND == 0 || !appends(size) {
            check_links(&raw)?;
        }
        let first = view.file_extent(&root, file.inode, 0)?;
        Ok(FileState {
            size,
            flags: inode_flags,
            is_inline: first
                .as_ref()
                .is_some_and(|extent| extent.kind == ExtentKind::Inline),
            is_empty: first.is_none(),
        })
    }

    /// Returns the size as a number of bytes if a file of this size can have its data in
    /// the tree.
    #[inline(never)]
    fn inline_size(&self, state: &FileState, size: u64) -> Option<usize> {
        let geometry = &self.volume.geometry;
        let most = INLINE_BYTES
            .min(geometry.leaf_capacity() - ITEM - INLINE_HEADER)
            .min(geometry.sector_size - 1);
        usize::try_from(size).ok().filter(|size| {
            (1..=most).contains(size)
                && (state.is_inline || state.is_empty)
                && state.flags & flags::NO_DATA_COW == 0
        })
    }

    /// Writes a small file, whose data is in the tree.
    #[inline(never)]
    fn write_inline(
        &self,
        file: FileId,
        size: usize,
        offset: u64,
        data: &[u8],
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let mut all = try_zeroed(size)?;
        self.read_file(file, 0, &mut all)?;
        // The offset is smaller than the size.
        let start = usize::try_from(offset).map_err(|_| BtrfsError::IntegerOverflow)?;
        all[start..start + data.len()].copy_from_slice(data);
        self.set_inline(file, &all, time)
    }

    /// Replaces the data of a small file.
    #[inline(never)]
    fn set_inline(&self, file: FileId, data: &[u8], time: BtrfsTimestamp) -> Result<()> {
        let set = |change: &mut Change<'_>| {
            let sector = change.geometry().sector();
            let (removed, _) = change.drop_extents(file, 0, sector, usize::MAX)?;
            if !data.is_empty() {
                change.add_inline(file, data)?;
            }
            let time = change.time.to_raw();
            let length = U64::new(data.len() as u64);
            change.touch_root(file.tree)?;
            change.edit_inode(file, |raw| {
                raw.size = length;
                // Space without data can come after the inline data.
                let old = raw.allocated_bytes.get().saturating_sub(removed);
                raw.allocated_bytes = U64::new(old + length.get());
                raw.modified = time;
                raw.changed = time;
            })
        };
        self.run_once(time, Need::Data, set, |()| {})
    }

    /// Moves the data of a small file out of the tree.
    fn unpack(&self, file: FileId, state: &FileState, time: BtrfsTimestamp) -> Result<()> {
        let sector = self.read_sector(file, 0, self.volume.geometry.sector())?;
        self.write_old_sector(file, state, 0, &sector, time)
    }

    /// Fills the sector at the end of a file with zeros, before the file gets longer.
    ///
    /// The bytes after the end are not part of the file yet.
    fn clear_tail(&self, file: FileId, state: &FileState, time: BtrfsTimestamp) -> Result<()> {
        let start = self.volume.geometry.sector_start(state.size);
        match self.clean_tail(file, start, state.size)? {
            Some(sector) => self.write_old_sector(file, state, start, &sector, time),
            None => Ok(()),
        }
    }

    /// Returns the sector at the end of a file with zeros after the end. Returns `None` if
    /// it has them.
    #[inline(never)]
    fn clean_tail(&self, file: FileId, start: u64, size: u64) -> Result<Option<Vec<u8>>> {
        let geometry = &self.volume.geometry;
        let inside = geometry.in_sector(size);
        if inside == 0 {
            return Ok(None);
        }
        let mut sector = self.read_sector(file, start, geometry.sector_end(size)?)?;
        if sector[inside..].iter().all(|&byte| byte == 0) {
            return Ok(None);
        }
        sector[inside..].fill(0);
        Ok(Some(sector))
    }

    /// Reads a sector of a file as if the file ended at `end`.
    #[inline(never)]
    fn read_sector(&self, file: FileId, start: u64, end: u64) -> Result<Vec<u8>> {
        let mut sector = try_zeroed(self.volume.geometry.sector_size)?;
        self.read_up_to(file, Some(end), start, &mut sector)?;
        Ok(sector)
    }

    /// Writes a sector again. Nobody can see a change of the file.
    fn write_old_sector(
        &self,
        file: FileId,
        state: &FileState,
        start: u64,
        sector: &[u8],
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let sectors = Sectors {
            start,
            head: Vec::new(),
            middle: sector,
            tail: Vec::new(),
        };
        self.write_sectors(file, state, &sectors, None, time)
            .map(drop)
    }

    /// Makes whole sectors from the data of a write, with the old bytes around it.
    #[inline(never)]
    fn make_sectors<'d>(&self, file: FileId, offset: u64, data: &'d [u8]) -> Result<Sectors<'d>> {
        let geometry = &self.volume.geometry;
        let size = geometry.sector_size;
        let skip = geometry.in_sector(offset);
        let mut sectors = Sectors {
            start: geometry.sector_start(offset),
            head: Vec::new(),
            middle: data,
            tail: Vec::new(),
        };
        if skip > 0 || data.len() < size {
            sectors.head = try_zeroed(size)?;
            let count = (size - skip).min(data.len());
            self.read_file(file, sectors.start, &mut sectors.head)?;
            sectors.head[skip..skip + count].copy_from_slice(&data[..count]);
            sectors.middle = &data[count..];
        }
        let rest = sectors.middle.len() % size;
        if rest > 0 {
            let (middle, last) = sectors.middle.split_at(sectors.middle.len() - rest);
            sectors.middle = middle;
            sectors.tail = try_zeroed(size)?;
            let start = sectors.start + (sectors.head.len() + middle.len()) as u64;
            self.read_file(file, start, &mut sectors.tail)?;
            sectors.tail[..rest].copy_from_slice(last);
        }
        Ok(sectors)
    }

    /// Writes sectors, and then gives them to the file, which ends at `end` or later.
    /// Without an end, nobody can see that the file changes, so its times stay. Returns the
    /// number of bytes that fit.
    #[inline(never)]
    fn write_sectors(
        &self,
        file: FileId,
        state: &FileState,
        sectors: &Sectors<'_>,
        end: Option<u64>,
        time: BtrfsTimestamp,
    ) -> Result<usize> {
        let mut sums = Vec::new();
        if state.flags & flags::NO_DATA_SUM == 0 {
            self.compute_sums(sectors, &mut sums)?;
        }
        let mut reserved = self.reserve(file, state, sectors, time)?;
        let length = self.write_segments(&reserved.segments, sectors)?;
        let segments = &reserved.segments;
        let end = end.map(|end| end.min(sectors.start + length as u64));
        let old_end = state.size;
        let add = |change: &mut Change<'_>| {
            change.fill_hole(file, old_end, sectors.start)?;
            change.add_segments(file, segments, &sums)?;
            let Some(end) = end else {
                return Ok(());
            };
            change.touch_root(file.tree)?;
            let time = change.time.to_raw();
            change.edit_inode(file, |raw| {
                raw.size = U64::new(raw.size.get().max(end));
                raw.modified = time;
                raw.changed = time;
            })
        };
        self.run_once(time, Need::Data, add, |()| {})?;
        reserved.is_used = true;
        Ok(length)
    }

    /// Writes the sectors to their space. Returns the number of bytes that have space.
    #[inline(never)]
    fn write_segments(&self, segments: &[Segment], sectors: &Sectors<'_>) -> Result<usize> {
        let mut length = 0;
        for segment in segments {
            let count =
                usize::try_from(segment.placed.length).map_err(|_| BtrfsError::IntegerOverflow)?;
            let mut logical = segment.placed.extent.logical + segment.placed.offset;
            sectors.for_each(length, length + count, |bytes| {
                self.volume.write(logical, bytes)?;
                logical += bytes.len() as u64;
                Ok(())
            })?;
            length += count;
        }
        Ok(length)
    }

    #[inline(never)]
    fn compute_sums(&self, sectors: &Sectors<'_>, sums: &mut Vec<u8>) -> Result<()> {
        let geometry = &self.volume.geometry;
        let size = geometry.checksum.size();
        sums.try_reserve_exact(sectors.len() / geometry.sector_size * size)?;
        sectors.for_each(0, sectors.len(), |bytes| {
            for sector in bytes.chunks_exact(geometry.sector_size) {
                sums.extend_from_slice(&geometry.checksum.compute(sector)[..size]);
            }
            Ok(())
        })
    }

    /// Takes space for sectors. It can be less than they need if the volume is full.
    #[inline(never)]
    fn reserve(
        &self,
        file: FileId,
        state: &FileState,
        sectors: &Sectors<'_>,
        time: BtrfsTimestamp,
    ) -> Result<Reservation<'_, R>> {
        let length = sectors.len() as u64;
        let (user, mut metadata) = loop {
            let entry = self.users.begin();
            let metadata = self.metadata.lock();
            if let Some(user) = entry.enter(&metadata.space) {
                break (user, metadata);
            }
        };
        let segments = metadata.change(&self.volume, time, |change| {
            change.find_space(file, state, sectors.start, length)
        })?;
        Ok(Reservation {
            writer: self,
            segments,
            _user: user,
            is_used: false,
        })
    }

    /// Cuts an open file to `size` bytes, or extends it with a hole.
    ///
    /// A file with very many extents gets shorter in several steps, and a crash can leave
    /// one of them.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size(&self, handle: &BtrfsHandle, size: u64, time: BtrfsTimestamp) -> Result<()> {
        let node = self.node(handle)?;
        if size > LARGEST_FILE {
            return Err(BtrfsError::FileTooLarge { size });
        }
        let _guard = node.data.lock();
        let file = node.file;
        let change = || self.change_end(file, size, time);
        if self.with_space(time, Need::Data, change)? {
            return Ok(());
        }
        let cut = |change: &mut Change<'_>| {
            let is_done = change.cut_file(file, size)?;
            if is_done {
                change.end_cut(file, size)?;
            }
            Ok(is_done)
        };
        while !self.run(time, Need::Release, cut, |_| {})? {}
        Ok(())
    }

    /// Does all of a change of the size that needs space. Returns whether nothing is left
    /// to do.
    #[inline(never)]
    fn change_end(&self, file: FileId, size: u64, time: BtrfsTimestamp) -> Result<bool> {
        let state = self.file_state(file, |old| old == size)?;
        if state.is_inline {
            if let Some(length) = self.inline_size(&state, size) {
                let mut data = try_zeroed(length)?;
                self.read_file(file, 0, &mut data)?;
                self.set_inline(file, &data, time)?;
                return Ok(true);
            }
            if size > 0 {
                self.unpack(file, &state, time)?;
            }
        } else if size > state.size {
            self.clear_tail(file, &state, time)?;
        }
        if size <= state.size {
            return Ok(false);
        }
        let extend = |change: &mut Change<'_>| {
            let end = change.geometry().sector_end(size)?;
            change.fill_hole(file, state.size, end)?;
            change.end_cut(file, size)
        };
        self.run_once(time, Need::Data, extend, |()| {})?;
        Ok(true)
    }
}

/// The part of an extent that a write can use in place.
struct InPlace {
    extent: Extent,
    offset: u64,
    end: u64,
    space: SegmentSpace,
}

impl View<'_> {
    /// Returns the space of a file at an offset if data can change there in place, or
    /// else the end of the part that needs new space.
    fn find_in_place(
        self,
        file: FileId,
        state: &FileState,
        offset: u64,
    ) -> Result<core::result::Result<InPlace, u64>> {
        let root = self.root(file.tree)?;
        let Some(extent) = self.file_extent(&root, file.inode, offset)? else {
            return Ok(Err(u64::MAX));
        };
        if extent.file_offset > offset {
            return Ok(Err(extent.file_offset));
        }
        // Inline data can end inside a sector, but new space has whole sectors.
        let sector = u32::try_from(self.io.geometry().sector_size)
            .map_err(|_| BtrfsError::IntegerOverflow)?;
        let end = extent.file_range_end(sector)?;
        let space = match extent.kind {
            ExtentKind::Preallocated => SegmentSpace::Unwritten,
            ExtentKind::Regular if state.flags & IN_PLACE == IN_PLACE => SegmentSpace::Written,
            _ => return Ok(Err(end)),
        };
        if extent.disk_logical == 0 || extent.compression != Compression::None {
            return Ok(Err(end));
        }
        let on_disk = Extent {
            logical: extent.disk_logical,
            length: extent.disk_bytes,
        };
        let target = Target {
            logical: on_disk.logical,
            length: on_disk.length,
            level: None,
        };
        let user = user_of(file, extent.file_offset, extent.extent_offset);
        if !self.is_only_user(target, user, root.last_snapshot)? {
            return Ok(Err(end));
        }
        Ok(Ok(InPlace {
            extent: on_disk,
            offset: extent.extent_offset + (offset - extent.file_offset),
            end,
            space,
        }))
    }
}

impl Change<'_> {
    /// Finds the space for a part of a file. It can be less at the end if the volume is
    /// full.
    fn find_space(
        &mut self,
        file: FileId,
        state: &FileState,
        start: u64,
        length: u64,
    ) -> Result<Vec<Segment>> {
        let mut segments: Vec<Segment> = Vec::new();
        let end = start + length;
        let mut goal = self.view().goal(file, start)?;
        let mut position = start;
        while position < end {
            let mut new_end = end;
            if state.flags & (flags::NO_DATA_COW | flags::PREALLOCATED) != 0 {
                match self.view().find_in_place(file, state, position)? {
                    Ok(found) => {
                        let length = found.end.min(end) - position;
                        let placed = Placed {
                            start: position,
                            extent: found.extent,
                            offset: found.offset,
                            length,
                        };
                        let space = found.space;
                        try_push(&mut segments, Segment { placed, space })?;
                        position += length;
                        continue;
                    }
                    Err(next) => new_end = next.min(end),
                }
            }
            let wanted = new_end - position;
            let sector = self.geometry().sector();
            let extent = match self.allocate(content::DATA, wanted, sector, goal) {
                Ok(extent) => extent,
                // The next try can have more groups.
                Err(BtrfsError::DiskFull)
                    if !segments.is_empty() && self.state.missing.is_none() =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            goal = Some(extent.end());
            let placed = Placed {
                start: position,
                extent,
                offset: 0,
                length: extent.length,
            };
            let space = SegmentSpace::New;
            try_push(&mut segments, Segment { placed, space })?;
            position += extent.length;
        }
        Ok(segments)
    }

    /// Gives the space of a write to a file. `sums` has the checksums of the data, or
    /// nothing.
    #[inline(never)]
    fn add_segments(&mut self, file: FileId, segments: &[Segment], sums: &[u8]) -> Result<()> {
        let geometry = self.geometry();
        let (mut removed, mut added, mut done) = (0, 0, 0);
        for Segment { placed, space } in segments {
            let sectors = usize::try_from(placed.length / geometry.sector())
                .map_err(|_| BtrfsError::IntegerOverflow)?;
            let size = sectors * geometry.checksum.size();
            if *space != SegmentSpace::Written {
                let end = placed.start + placed.length;
                let (bytes, _) = self.drop_extents(file, placed.start, end, usize::MAX)?;
                removed += bytes;
                added += placed.length;
                self.add_file_extent(file, placed, *space == SegmentSpace::New)?;
                if let Some(sums) = sums.get(done..done + size).filter(|sums| !sums.is_empty()) {
                    self.add_checksums(placed.extent.logical + placed.offset, sums)?;
                }
            }
            done += size;
        }
        if removed != added {
            self.edit_inode(file, |raw| {
                let old = raw.allocated_bytes.get();
                raw.allocated_bytes = U64::new((old + added).saturating_sub(removed));
            })?;
        }
        Ok(())
    }

    /// Adds holes where a file has no extent from its old end to `end`. Only a volume
    /// without the feature `no_holes` needs them.
    #[inline(never)]
    fn fill_hole(&mut self, file: FileId, old_end: u64, end: u64) -> Result<()> {
        let mut position = self.geometry().sector_end(old_end)?;
        while position < end && !self.geometry().no_holes {
            let root = self.view().root(file.tree)?;
            let next = self.view().file_extent(&root, file.inode, position)?;
            let sector = u32::try_from(self.geometry().sector_size)
                .map_err(|_| BtrfsError::IntegerOverflow)?;
            let (start, next_end) = match &next {
                Some(next) => (next.file_offset, next.file_range_end(sector)?),
                None => (end, end),
            };
            self.add_hole(file, position, start.min(end))?;
            position = next_end;
        }
        Ok(())
    }

    /// Ends a change of the size of a file.
    fn end_cut(&mut self, file: FileId, size: u64) -> Result<()> {
        let time = self.time.to_raw();
        self.touch_root(file.tree)?;
        self.edit_inode(file, |raw| {
            raw.size = U64::new(size);
            raw.modified = time;
            raw.changed = time;
        })
    }
}

impl View<'_> {
    /// The address after the data before an offset, where new data should go.
    fn goal(self, file: FileId, start: u64) -> Result<Option<u64>> {
        let Some(last) = start.checked_sub(1) else {
            return Ok(None);
        };
        let root = self.root(file.tree)?;
        let extent = self.file_extent(&root, file.inode, last)?;
        Ok(extent
            .filter(|extent| {
                extent.file_offset <= last
                    && super::extents::is_plain(extent)
                    && extent.file_offset + extent.logical_bytes == start
            })
            .map(|extent| extent.disk_logical + extent.extent_offset + extent.logical_bytes))
    }
}
