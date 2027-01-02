//! Reads and writes of open files.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_push, try_resize, try_to_vec};

use super::attribute::{Attribute, Body, Mapped, SPARSE, kind};
use super::bytes::{narrow, put, u32_at, wide};
use super::content::{Content, Storage};
use super::directory::touch;
use super::inode::Inode;
use super::open::{Node, NtfsHandle, Place};
use super::runs::{Run, Runs};
use super::volume::{Disk, Volume};
use super::{MAX_SIZE, Metadata, NtfsWriter, end_of};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};
use crate::structured_values::NtfsFileAttributeFlags;
use crate::time::NtfsTime;
use crate::usn_journal::UsnReason;

/// New clusters for a write, and the data runs of the stream with them.
struct Growth {
    runs: Runs,
    /// The first cluster and the number of clusters of each new part.
    parts: Vec<(u64, u64)>,
    /// The number of the reservation.
    reservation: u64,
}

/// A change of an open stream that the file record must get.
struct Recorded<'c> {
    node: &'c Node,
    time: u64,
    reason: UsnReason,
    reservation: Option<u64>,
}

impl NtfsWriter {
    /// Returns the size of an open stream. A directory has the size 0. A file of
    /// the filesystem itself has the size of the last read.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume.
    pub fn size(&self, handle: &NtfsHandle) -> Result<u64> {
        Ok(self.files.get(handle)?.content()?.size)
    }

    /// Reads from an open stream, and returns the number of bytes. It is smaller
    /// than the buffer only at the end of the stream.
    ///
    /// A read waits only for a change that cuts the same file.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is not an open stream of this volume, or if
    /// the data cannot be read.
    pub fn read<T: Read + Seek>(
        &self,
        fs: &mut T,
        handle: &NtfsHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let node = self.files.get(handle)?;
        let _data = node.data.share();
        let cluster_size = u64::from(self.ntfs.cluster_size());
        if node.is_system {
            return self.read_system(fs, node, offset, buffer);
        }
        node.content()?.read(fs, cluster_size, offset, buffer)
    }

    /// Reads from a file of the filesystem itself. Each change of the metadata can
    /// give it other clusters, so its content comes from the volume again.
    fn read_system<T: Read + Seek>(
        &self,
        fs: &mut T,
        node: &Node,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let metadata = self.metadata.share();
        let volume = &metadata.volume;
        let Place::Linked(reference) = node.place() else {
            return Err(NtfsError::UnknownHandle);
        };
        let inode = volume.load_reference(fs, reference)?;
        let content = Shared::try_new(Content::of(volume, fs, &inode, &node.name)?)?;
        node.set_content(content.clone());
        content.read(fs, volume.cluster_size, offset, buffer)
    }

    /// Writes `data` to an open stream at `offset`, and returns the number of
    /// bytes. It is smaller than `data` only if the volume is full after them.
    ///
    /// A write beyond the end fills the space in between with zeros, or with a
    /// hole if the file is sparse. A failed write does not change the size. `time`
    /// becomes the time of the change. The file record gets it with the next
    /// [`flush`](Self::flush), if the write needs no new space.
    ///
    /// Writes to clusters that have data go on at the same time. Writes that make
    /// one stream longer wait for each other. None of them stops a write to
    /// another file, or a read.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::DiskFull`] or [`NtfsError::FileTooLarge`] if the file
    /// cannot grow, and [`NtfsError::CompressedFile`],
    /// [`NtfsError::EncryptedFile`] or [`NtfsError::WofFile`] if the writer
    /// cannot store data in this form.
    pub fn write<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &NtfsHandle,
        offset: u64,
        data: &[u8],
        time: NtfsTime,
    ) -> Result<usize> {
        let node = self.files.get(handle)?;
        let time = time.nt_timestamp();
        let end = end_of(offset, data.len())?;
        let _data = node.data.share();
        if self.write_stored(fs, node, offset, data, time)? {
            return Ok(data.len());
        }
        let _growth = node.growth.lock();
        // Another write can have made the space meanwhile.
        if self.write_stored(fs, node, offset, data, time)? {
            return Ok(data.len());
        }
        let cluster_size = u64::from(self.ntfs.cluster_size());
        let mut end = end;
        loop {
            let part = &data[..narrow(end - offset)?];
            match self.write_new(fs, node, offset, part, time) {
                Ok(()) => return Ok(part.len()),
                Err(NtfsError::DiskFull) => {}
                Err(error) => return Err(error),
            }
            // A shorter write can still fit.
            let half = offset + (end - offset) / 2;
            let space = self.reachable_end(node)?.filter(|space| *space < end);
            end = space.unwrap_or(half).max(half) / cluster_size * cluster_size;
            if end <= offset {
                return Err(NtfsError::DiskFull);
            }
        }
    }

    /// The end that the free clusters permit for a stream without a hole.
    fn reachable_end(&self, node: &Node) -> Result<Option<u64>> {
        /// What the metadata can need.
        const MARGIN: u64 = 4;

        let content = node.content()?;
        let Storage::Clusters { runs, .. } = &content.storage else {
            return Ok(None);
        };
        let free = self.metadata.share().volume.clusters.available();
        let clusters = runs.length() + free.saturating_sub(MARGIN);
        Ok(clusters.checked_mul(u64::from(self.ntfs.cluster_size())))
    }

    /// Writes to clusters that exist and have valid data. Returns whether the
    /// whole range has such clusters.
    fn write_stored<T: Disk>(
        &self,
        fs: &mut T,
        node: &Node,
        offset: u64,
        data: &[u8],
        time: u64,
    ) -> Result<bool> {
        let content = node.content()?;
        if node.is_system {
            return Err(NtfsError::SystemFile);
        }
        content.check_writable()?;
        if data.is_empty() {
            return Ok(true);
        }
        let cluster_size = u64::from(self.ntfs.cluster_size());
        if !content.is_stored(cluster_size, offset, offset + wide(data.len())) {
            return Ok(false);
        }
        if let Storage::Clusters { runs, .. } = &content.storage {
            runs.write(fs, cluster_size, offset, data)?;
        }
        node.note_write(time, reason(node, Kind::Overwrite));
        Ok(true)
    }

    /// Writes data that changes where the stream is or where its valid data ends.
    /// The caller has the lock of the growth.
    fn write_new<T: Disk>(
        &self,
        fs: &mut T,
        node: &Node,
        offset: u64,
        data: &[u8],
        time: u64,
    ) -> Result<()> {
        let content = node.content()?;
        let end = offset + wide(data.len());
        let kind = if end > content.size {
            Kind::Extend
        } else {
            Kind::Overwrite
        };
        let recorded = Recorded {
            node,
            time,
            reason: reason(node, kind),
            reservation: None,
        };
        if let Storage::Record(old) = &content.storage
            && end <= self.record_limit()
        {
            let mut value = try_to_vec(old)?;
            if end > content.size {
                try_resize(&mut value, narrow(end)?)?;
            }
            put(&mut value, narrow(offset)?, data);
            return self.record(fs, &recorded, true, |_, _, attribute| {
                set_body(attribute, Body::Resident(value), 0)
            });
        }

        let growth = self.reserve(fs, &content, offset, end)?;
        let reservation = growth.reservation;
        let written = self.write_data(fs, &content, &growth, offset, data);
        let recorded = Recorded {
            reservation: Some(reservation),
            ..recorded
        };
        let cluster_size = u64::from(self.ntfs.cluster_size());
        let result = written.and_then(|()| {
            let (valid, unit) = match &content.storage {
                Storage::Clusters { valid, unit, .. } => (*valid, Some(*unit)),
                _ => (content.size, None),
            };
            let is_sparse = content.is_sparse;
            let was_resident = matches!(content.storage, Storage::Record(_));
            self.record(fs, &recorded, was_resident, |volume, _, attribute| {
                let mapped = Mapped {
                    runs: growth.runs,
                    size: content.size.max(end),
                    initialized: valid.max(end),
                    unit: unit.unwrap_or(if is_sparse { volume.sparse_unit() } else { 0 }),
                };
                let flags = if is_sparse { SPARSE } else { 0 };
                set_body(attribute, Body::Mapped(mapped), flags)
            })
        });
        if result.is_err() {
            // The clusters are free again, if the record does not have them.
            self.metadata.lock().volume.clusters.give_back(reservation);
            return result;
        }
        match &content.storage {
            Storage::Clusters { runs, .. } => {
                content.write_part(fs, cluster_size, runs, (offset, data), true)
            }
            _ => Ok(()),
        }
    }

    /// The largest value that stays in a file record.
    fn record_limit(&self) -> u64 {
        u64::from(self.ntfs.file_record_size()) * 3 / 4
    }

    /// Reserves the clusters that the stream does not have for `offset..end`.
    fn reserve<T: Disk>(
        &self,
        fs: &mut T,
        content: &Content,
        offset: u64,
        end: u64,
    ) -> Result<Growth> {
        let cluster_size = u64::from(self.ntfs.cluster_size());
        let old = match &content.storage {
            Storage::Clusters { runs, .. } => runs.try_clone()?,
            _ => Runs::default(),
        };
        let mut metadata = self.metadata.lock();
        metadata.marks_set(fs)?;
        let volume = &mut metadata.volume;
        let unit = match &content.storage {
            Storage::Clusters { unit, .. } => 1 << u32::from(*unit).min(16),
            _ if content.is_sparse => 1 << volume.sparse_unit(),
            _ => 1,
        };
        let reserve = || {
            let mut runs = old;
            let mut parts = Vec::new();
            let first_new = runs.length();
            let count = end.div_ceil(cluster_size).next_multiple_of(unit);
            runs.push(Run::hole(count.saturating_sub(first_new)))?;
            // A sparse stream only gets the clusters of the data, and of the value
            // that was in the record.
            let (first, last) = if content.is_sparse {
                let first = offset / cluster_size / unit * unit;
                let last = end.div_ceil(cluster_size).next_multiple_of(unit);
                (first, last.min(runs.length()))
            } else {
                (first_new.min(offset / cluster_size), count)
            };
            let mut missing = Vec::new();
            let has_head = matches!(content.storage, Storage::Record(_)) && content.size > 0;
            if has_head && first > 0 {
                let head = content.size.div_ceil(cluster_size).next_multiple_of(unit);
                try_push(&mut missing, (0, head.min(first)))?;
            }
            runs.for_range(first, last, |vcn, run| {
                if run.lcn.is_none() {
                    try_push(&mut missing, (vcn, run.length))?;
                }
                Ok(())
            })?;
            let needed: u64 = missing.iter().map(|(_, length)| *length).sum();
            if needed > volume.clusters.available() {
                return Err(NtfsError::DiskFull);
            }
            for (vcn, length) in missing {
                let before = vcn.checked_sub(1).and_then(|vcn| runs.at(vcn)?.lcn);
                let mut place = Runs::default();
                volume.allocate_after(fs, &mut place, length, (before, runs.length()))?;
                runs = runs.with(vcn, &place)?;
                try_push(&mut parts, (vcn, length))?;
            }
            let reservation = volume.clusters.reserve_taken()?;
            Ok(Growth {
                runs,
                parts,
                reservation,
            })
        };
        let result = reserve();
        if result.is_err() {
            metadata.volume.roll_back();
        }
        result
    }

    /// Writes the data to its clusters, and zeros to all that becomes valid
    /// around it. Nobody reads these bytes before the record has them.
    fn write_data<T: Disk>(
        &self,
        fs: &mut T,
        content: &Content,
        growth: &Growth,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let cluster_size = u64::from(self.ntfs.cluster_size());
        let end = offset + wide(data.len());
        let valid = match &content.storage {
            Storage::Clusters { valid, .. } => *valid,
            _ => content.size,
        };
        let mut clear = |start: u64, end: u64| {
            if start < end {
                growth.runs.clear(fs, cluster_size, start, end - start)?;
            }
            Ok::<_, NtfsError>(())
        };
        clear(valid, offset)?;
        for (vcn, length) in &growth.parts {
            let (start, stop) = (vcn * cluster_size, (vcn + length) * cluster_size);
            clear(start, stop.min(offset).min(valid))?;
            clear(start.max(end), stop.min(valid))?;
        }
        if let Storage::Record(old) = &content.storage {
            growth.runs.write(fs, cluster_size, 0, old)?;
        }
        // A write that fails must not change the old data, so it waits.
        content.write_part(fs, cluster_size, &growth.runs, (offset, data), false)
    }

    /// Changes the body of an open stream, and stores the file. `change` returns the
    /// old body.
    fn record<T: Disk>(
        &self,
        fs: &mut T,
        recorded: &Recorded<'_>,
        was_resident: bool,
        change: impl FnOnce(&mut Volume, &mut T, &mut Attribute) -> Body,
    ) -> Result<()> {
        self.record_with(fs, recorded, |volume, fs, inode| {
            let name = &recorded.node.name;
            let damaged = inode.damaged("it does not have an open stream");
            let attribute = inode.find_mut(kind::DATA, name).ok_or(damaged)?;
            match change(volume, fs, attribute) {
                // A change of the name can have moved the value to clusters.
                Body::Mapped(old) if was_resident => volume.release(&old.runs),
                _ => Ok(()),
            }
        })
    }

    /// Changes the file of an open stream.
    fn record_with<T: Disk>(
        &self,
        fs: &mut T,
        recorded: &Recorded<'_>,
        change: impl FnOnce(&mut Volume, &mut T, &mut Inode) -> Result<()>,
    ) -> Result<()> {
        let Recorded { node, time, .. } = *recorded;
        let unfinished = node.unfinished();
        let reasons = unfinished.logged | unfinished.unlogged | recorded.reason;
        let operation = |metadata: &mut Metadata, fs: &mut T| {
            let Metadata {
                volume, detached, ..
            } = metadata;
            volume.time = time;
            if let Some(reservation) = recorded.reservation {
                volume.clusters.claim(reservation)?;
            }
            let (mut inode, number) = match node.place() {
                Place::Linked(reference) => (volume.load_reference(fs, reference)?, None),
                Place::Detached(number) => {
                    let file = detached.iter().find(|file| file.number == number);
                    let file = file.ok_or(NtfsError::UnknownHandle)?;
                    (file.inode.try_clone()?, Some(number))
                }
                Place::Closed => return Err(NtfsError::UnknownHandle),
            };
            change(volume, fs, &mut inode)?;
            if number.is_none() {
                touch(&mut inode, time, true);
                if let Some(information) = inode.value_mut(kind::STANDARD_INFORMATION, &[])
                    && let Some(flags) = u32_at(information, 32)
                {
                    let flags = flags | NtfsFileAttributeFlags::ARCHIVE.bits();
                    put(information, 32, &flags.to_le_bytes());
                }
                if reasons != unfinished.logged {
                    volume.log(fs, &mut inode, reasons, time)?;
                }
                volume.store_inode(fs, &mut inode)?;
                volume.update_entries(fs, &inode)?;
            }
            let content = Content::of(volume, fs, &inode, &node.name)?;
            Ok((Shared::try_new(content)?, inode, number))
        };
        self.change(fs, operation, |metadata, (content, inode, number)| {
            node.set_content(content);
            node.finish(&unfinished, reasons);
            let mut detached = metadata.detached.iter_mut();
            if let Some(file) = detached.find(|file| Some(file.number) == number) {
                file.inode = inode;
            }
        })
    }

    /// Cuts an open stream to `size` bytes, or makes it longer. The new bytes read
    /// as zeros. If the file is not sparse, they get clusters.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_size<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &NtfsHandle,
        size: u64,
        time: NtfsTime,
    ) -> Result<()> {
        let node = self.files.get(handle)?;
        // No read and no write uses the clusters that become free.
        let _data = node.data.lock();
        let content = node.content()?;
        if node.is_system {
            return Err(NtfsError::SystemFile);
        }
        content.check_writable()?;
        if size > MAX_SIZE {
            return Err(NtfsError::FileTooLarge);
        }
        if size == content.size {
            return Ok(());
        }
        let kind = if size > content.size {
            Kind::Extend
        } else {
            Kind::Truncate
        };
        let recorded = Recorded {
            node,
            time: time.nt_timestamp(),
            reason: reason(node, kind),
            reservation: None,
        };
        let limit = self.record_limit();
        self.record_with(fs, &recorded, |volume, fs, inode| {
            let damaged = inode.damaged("it does not have an open stream");
            let attribute = inode.find_mut(kind::DATA, &node.name).ok_or(damaged)?;
            if let Body::Resident(value) = &mut attribute.body {
                if size <= limit {
                    return Ok(try_resize(value, narrow(size)?)?);
                }
                volume.make_mapped(fs, attribute, content.is_sparse)?;
            }
            resize_mapped(volume, fs, attribute, size)
        })
    }

    /// Makes an open file sparse: the parts that nobody writes get no clusters
    /// from now on.
    ///
    /// # Errors
    ///
    /// See [`write`](Self::write).
    pub fn set_sparse<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &NtfsHandle,
        time: NtfsTime,
    ) -> Result<()> {
        let node = self.files.get(handle)?;
        let _data = node.data.lock();
        let content = node.content()?;
        if node.is_system {
            return Err(NtfsError::SystemFile);
        }
        content.check_writable()?;
        let recorded = Recorded {
            node,
            time: time.nt_timestamp(),
            reason: UsnReason::BASIC_INFO_CHANGE,
            reservation: None,
        };
        self.record_with(fs, &recorded, |volume, _, inode| {
            let information = inode.value_mut(kind::STANDARD_INFORMATION, &[]);
            if let Some(information) = information
                && let Some(flags) = u32_at(information, 32)
            {
                let flags = flags | NtfsFileAttributeFlags::SPARSE_FILE.bits();
                put(information, 32, &flags.to_le_bytes());
            }
            let unit = volume.sparse_unit();
            if let Some(attribute) = inode.find_mut(kind::DATA, &node.name)
                && let Body::Mapped(mapped) = &mut attribute.body
                && attribute.flags & SPARSE == 0
            {
                attribute.flags |= SPARSE;
                mapped.unit = unit;
                let length = mapped.runs.length();
                let rest = length.next_multiple_of(mapped.unit_clusters()) - length;
                mapped.runs.push(Run::hole(rest))?;
            }
            Ok(())
        })
    }
}

/// Puts a new body into an attribute, and returns the old one.
fn set_body(attribute: &mut Attribute, body: Body, flags: u16) -> Body {
    attribute.flags = flags;
    core::mem::replace(&mut attribute.body, body)
}

/// Changes the size of a stream that has clusters.
fn resize_mapped<T: Disk>(
    volume: &mut Volume,
    fs: &mut T,
    attribute: &mut Attribute,
    size: u64,
) -> Result<()> {
    let is_sparse = attribute.flags & SPARSE != 0;
    let Body::Mapped(mapped) = &mut attribute.body else {
        return Ok(());
    };
    if size == 0 {
        volume.release(&mapped.runs)?;
        attribute.flags = 0;
        attribute.body = Body::Resident(Vec::new());
        return Ok(());
    }
    let count = size
        .div_ceil(volume.cluster_size)
        .next_multiple_of(mapped.unit_clusters());
    let length = mapped.runs.length();
    if count < length {
        let mut rest = Runs::default();
        mapped
            .runs
            .for_range(count, length, |_, run| rest.push(run))?;
        volume.release(&rest)?;
        mapped.runs = mapped.runs.first(count)?;
    } else if is_sparse {
        mapped.runs.push(Run::hole(count - length))?;
    } else {
        volume.allocate(fs, &mut mapped.runs, count - length)?;
    }
    mapped.size = size;
    mapped.initialized = mapped.initialized.min(size);
    Ok(())
}

enum Kind {
    Overwrite,
    Extend,
    Truncate,
}

/// What the journal tells about a change of the data.
fn reason(node: &Node, kind: Kind) -> UsnReason {
    match (kind, node.name.is_empty()) {
        (Kind::Overwrite, true) => UsnReason::DATA_OVERWRITE,
        (Kind::Extend, true) => UsnReason::DATA_EXTEND,
        (Kind::Truncate, true) => UsnReason::DATA_TRUNCATION,
        (Kind::Overwrite, false) => UsnReason::NAMED_DATA_OVERWRITE,
        (Kind::Extend, false) => UsnReason::NAMED_DATA_EXTEND,
        (Kind::Truncate, false) => UsnReason::NAMED_DATA_TRUNCATION,
    }
}
