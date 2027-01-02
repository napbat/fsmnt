//! The structures of a volume that all operations share.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::{Shared, try_box_with, try_push, try_zeroed};

use super::attribute::{Attribute, Body, kind};
use super::bitmap::Bitmap;
use super::bytes::{fill_at, narrow, put, short, u16_at, wide};
use super::cache::Cache;
use super::inode::{FLAG_IN_USE, Inode};
use super::runs::{Run, Runs};
use super::stage::{Rank, Stage, protect};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};
use crate::ntfs::Ntfs;

/// A source that the writer can change.
pub(super) trait Disk: Read + Write + Seek {}

impl<T: Read + Write + Seek> Disk for T {}

/// The first file record that a file of a user can have.
pub(super) const FIRST_USER_RECORD: u64 = 24;
pub(super) const ROOT_RECORD: u64 = 5;
const MFT_RECORD: u64 = 0;
/// The table of the file records grows by this size, if there is space.
const TABLE_STEP: u64 = 64 * 1024;

/// The table of the file records before the operation made it longer.
#[derive(Debug)]
pub(super) struct TableBefore {
    pub(super) records: Runs,
    pub(super) bitmap: Runs,
    pub(super) count: u64,
}

/// The records of the files that keep information about all other files.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Services {
    pub(super) object_ids: Option<u64>,
    pub(super) quota: Option<u64>,
    pub(super) reparse_points: Option<u64>,
    pub(super) journal: Option<u64>,
}

#[derive(Debug)]
pub(super) struct Volume {
    pub(super) ntfs: Shared<Ntfs>,
    pub(super) cluster_size: u64,
    pub(super) record_size: usize,
    pub(super) cluster_count: u64,
    pub(super) clusters: Bitmap,
    pub(super) records: Bitmap,
    /// The clusters of `$MFT`.
    pub(super) mft: Runs,
    pub(super) mft_before: Option<TableBefore>,
    /// The clusters of `$MFTMirr`, and the number of records in it.
    pub(super) mirror: Runs,
    pub(super) mirrored: u64,
    pub(super) stage: Stage,
    pub(super) cache: Cache,
    pub(super) services: Services,
    /// Whether the headers of the file records have the form of version 3.1.
    pub(super) has_record_numbers: bool,
    /// The last security identifier that a new file got: the one of the parent,
    /// whether the file is a directory, and the result.
    pub(super) security_cache: Option<(u32, bool, u32)>,
    /// The time of the last change.
    pub(super) time: u64,
    /// Whether a new long name also gets a short one.
    pub(super) makes_short_names: bool,
    /// Whether a failed write left a state that the writer cannot read.
    pub(super) is_broken: bool,
    /// Where the next search for clusters and for a record starts.
    next_cluster: u64,
    next_record: u64,
}

fn mapped_data(inode: &Inode, kind: u32) -> Result<(Runs, u64)> {
    match inode.find(kind, &[]).map(|attribute| &attribute.body) {
        Some(Body::Mapped(mapped)) if !mapped.runs.has_hole() => {
            Ok((mapped.runs.try_clone()?, mapped.size))
        }
        _ => Err(NtfsError::NotWritable {
            reason: "a system file of it has no clusters",
        }),
    }
}

impl Volume {
    /// Reads the tables of the volume. `ntfs` must have its `$UpCase` table.
    pub(super) fn open<T: Read + Seek>(fs: &mut T, ntfs: Shared<Ntfs>) -> Result<Box<Self>> {
        const MIRROR_RECORD: u64 = 1;
        const BITMAP_RECORD: u64 = 6;

        let cluster_size = u64::from(ntfs.cluster_size());
        let record_size = narrow(u64::from(ntfs.file_record_size()))?;
        let clusters = ntfs.size() / cluster_size;
        // The first record tells where all the others are.
        let mut mft = Runs::default();
        let first = ntfs
            .mft_position()
            .value()
            .ok_or(NtfsError::InvalidMftLcn)?;
        mft.push(Run {
            lcn: Some(first.get() / cluster_size),
            length: wide(record_size).div_ceil(cluster_size),
        })?;
        let empty = |fs: &mut T, bits| {
            Bitmap::open(fs, Runs::default(), cluster_size, bits, FIRST_USER_RECORD)
        };
        // The structure is too large for a small stack.
        let (clusters_bitmap, records) = (empty(fs, 0)?, empty(fs, 0)?);
        let mut volume = try_box_with(|| Self {
            cluster_size,
            record_size,
            cluster_count: clusters,
            clusters: clusters_bitmap,
            records,
            mft,
            mft_before: None,
            mirror: Runs::default(),
            mirrored: 0,
            stage: Stage::default(),
            cache: Cache::default(),
            services: Services::default(),
            has_record_numbers: true,
            security_cache: None,
            time: 0,
            makes_short_names: false,
            is_broken: false,
            next_cluster: 0,
            next_record: FIRST_USER_RECORD,
            ntfs,
        })?;
        volume.has_record_numbers = volume.load_table(fs)?;

        let (runs, size) = mapped_data(&volume.load_inode(fs, MIRROR_RECORD)?, kind::DATA)?;
        volume.mirror = runs;
        volume.mirrored = size / wide(record_size);
        let (runs, size) = mapped_data(&volume.load_inode(fs, BITMAP_RECORD)?, kind::DATA)?;
        if size < clusters.div_ceil(8) {
            return Err(NtfsError::NotWritable {
                reason: "its bitmap is too small",
            });
        }
        volume.clusters = Bitmap::open(fs, runs, cluster_size, clusters, 1)?;
        Ok(volume)
    }

    /// Reads where the file records are, and whether they have their number.
    fn load_table<T: Read + Seek>(&mut self, fs: &mut T) -> Result<bool> {
        /// The header of version 3.0 ends before the number of the record.
        const OLD_HEADER: u16 = 42;

        let has_many_records = NtfsError::NotWritable {
            reason: "its $MFT has more than one record",
        };
        if self.ntfs.mft_map().is_some() {
            return Err(has_many_records);
        }
        let data = self.read_record(fs, MFT_RECORD)?;
        let has_record_numbers = u16_at(&data, 4).is_some_and(|offset| offset > OLD_HEADER);
        let inode = self.load_inode(fs, MFT_RECORD)?;
        if inode.has_extensions() {
            return Err(has_many_records);
        }
        let (mft, size) = mapped_data(&inode, kind::DATA)?;
        let (bitmap, bitmap_size) = mapped_data(&inode, kind::BITMAP)?;
        let count = size / wide(self.record_size);
        if bitmap_size < count.div_ceil(8) || count <= FIRST_USER_RECORD {
            return Err(NtfsError::NotWritable {
                reason: "the bitmap of its $MFT is too small",
            });
        }
        self.mft = mft;
        self.records = Bitmap::open(fs, bitmap, self.cluster_size, count, FIRST_USER_RECORD)?;
        Ok(has_record_numbers)
    }

    /// Checks that the first records are the same in `$MFTMirr`.
    pub(super) fn check_mirror<T: Read + Seek>(&self, fs: &mut T) -> Result<()> {
        // Windows writes only four records there, even if there is space for more.
        let length = narrow(self.mirrored.min(4) * wide(self.record_size))?;
        let (mut table, mut mirror) = (try_zeroed(length)?, try_zeroed(length)?);
        self.mft.read(fs, self.cluster_size, 0, &mut table)?;
        self.mirror.read(fs, self.cluster_size, 0, &mut mirror)?;
        if self.mirrored == 0 || table != mirror {
            return Err(NtfsError::NotWritable {
                reason: "its $MFT and its $MFTMirr are different",
            });
        }
        Ok(())
    }

    /// Reads the tables again after a write failed.
    pub(super) fn reload<T: Read + Seek>(&mut self, fs: &mut T) -> Result<()> {
        self.security_cache = None;
        self.cache.clear();
        self.load_table(fs)?;
        self.clusters.count_free(fs)
    }

    /// Reads a file record, with the changes of this operation.
    pub(super) fn read_record<T: Read + Seek>(&self, fs: &mut T, number: u64) -> Result<Vec<u8>> {
        if let Some(data) = self.stage.record(number) {
            return Ok(fsmnt_parser_core::memory::try_to_vec(data)?);
        }
        let offset = number
            .checked_mul(wide(self.record_size))
            .filter(|offset| offset / self.cluster_size < self.mft.length())
            .ok_or(NtfsError::InvalidFileRecordNumber {
                file_record_number: number,
            })?;
        self.read_stored(fs, &self.mft, offset, self.record_size, Some(b"FILE"))
    }

    /// The clusters that hold no `$MFT`, so that it can grow in one piece.
    fn table_zone(&self) -> Range<u64> {
        let start = self.mft.next_lcn().unwrap_or(0);
        start..(start + self.clusters.bits() / 8).min(self.clusters.bits())
    }

    /// Adds `count` clusters to `runs`, close to its last one.
    pub(super) fn allocate<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        runs: &mut Runs,
        count: u64,
    ) -> Result<()> {
        let (last, size) = (runs.next_lcn().map(|next| next - 1), runs.length());
        self.allocate_after(fs, runs, count, (last, size))
    }

    /// Adds `count` clusters to `runs`, which is a part of a stream with `size`
    /// clusters. They come after the cluster `last`, if the next one is free.
    ///
    /// A stream that cannot go on there gets a new place, with as much space
    /// after it as it has clusters. So streams that grow at the same time have few
    /// data runs.
    pub(super) fn allocate_after<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        runs: &mut Runs,
        mut count: u64,
        (last, size): (Option<u64>, u64),
    ) -> Result<()> {
        if count > self.clusters.available() {
            return Err(NtfsError::DiskFull);
        }
        let zone = self.table_zone();
        if count == 0 {
            return Ok(());
        }
        let (mut hint, goes_on) = match last {
            Some(last) if self.clusters.is_free(fs, last + 1)? => (last + 1, true),
            _ => (self.next_cluster, false),
        };
        let space = if goes_on {
            0
        } else {
            size.min(self.cluster_count / 64)
        };
        while count > 0 {
            let found = self.clusters.take(fs, hint, count, 1, &zone)?;
            let length = found.end - found.start;
            self.forget(found.start, length);
            runs.push(Run {
                lcn: Some(found.start),
                length,
            })?;
            count -= length;
            hint = found.end;
            if !goes_on || found.contains(&self.next_cluster) {
                self.next_cluster = hint + space;
            }
        }
        Ok(())
    }

    /// Removes clusters that get another use from the cache.
    fn forget(&mut self, lcn: u64, length: u64) {
        let start = lcn * self.cluster_size;
        self.cache
            .forget(&(start..start + length * self.cluster_size));
    }

    /// Frees clusters at the end of the operation.
    pub(super) fn release(&mut self, runs: &Runs) -> Result<()> {
        for run in runs.list() {
            if let Some(lcn) = run.lcn {
                self.forget(lcn, run.length);
                self.clusters.release(lcn..lcn + run.length)?;
            }
        }
        Ok(())
    }

    /// Takes a free file record. Returns its number, and a header for it.
    pub(super) fn allocate_record<T: Disk>(&mut self, fs: &mut T) -> Result<(u64, Vec<u8>)> {
        let hint = self.next_record;
        let found = match self.records.take(fs, hint, 1, 1, &(0..0)) {
            Err(NtfsError::DiskFull) => {
                self.grow_table(fs)?;
                self.records.take(fs, hint, 1, 1, &(0..0))?
            }
            found => found?,
        };
        let number = found.start;
        self.next_record = number;
        // The sequence number tells old references from new ones.
        let (sequence, update) = match self.read_record(fs, number) {
            Ok(old) => {
                if u16_at(&old, 22).unwrap_or(0) & FLAG_IN_USE != 0 {
                    return Err(NtfsError::Damaged {
                        record: number,
                        reason: "the bitmap says that it is free, but it is in use",
                    });
                }
                let update = u16_at(&old, 4).and_then(|at| u16_at(&old, usize::from(at)));
                (u16_at(&old, 16).unwrap_or(0).max(1), update.unwrap_or(1))
            }
            Err(NtfsError::Io(error)) => return Err(NtfsError::Io(error)),
            Err(NtfsError::OutOfMemory) => return Err(NtfsError::OutOfMemory),
            // Nobody used this record before.
            Err(_) => (1, 1),
        };
        let mut header = self.empty_header(number)?;
        put(&mut header, 16, &sequence.to_le_bytes());
        put(&mut header, 22, &FLAG_IN_USE.to_le_bytes());
        let at = usize::from(u16_at(&header, 4).unwrap_or(0));
        put(&mut header, at, &update.to_le_bytes());
        Ok((number, header))
    }

    /// The part of a file record before its attributes.
    fn empty_header(&self, number: u64) -> Result<Vec<u8>> {
        let sequence_offset = if self.has_record_numbers { 48 } else { 42 };
        let sequence_count = 1 + self.record_size / 512;
        let length = (sequence_offset + 2 * sequence_count).next_multiple_of(8);
        let mut header = try_zeroed(length)?;
        put(&mut header, 0, b"FILE");
        put(&mut header, 4, &short(sequence_offset).to_le_bytes());
        put(&mut header, 6, &short(sequence_count).to_le_bytes());
        put(&mut header, 16, &1_u16.to_le_bytes());
        put(&mut header, 20, &short(length).to_le_bytes());
        put(
            &mut header,
            28,
            &super::bytes::long(self.record_size).to_le_bytes(),
        );
        if self.has_record_numbers {
            let number = u32::try_from(number).map_err(|_| NtfsError::DiskFull)?;
            put(&mut header, 44, &number.to_le_bytes());
        }
        Ok(header)
    }

    /// Makes `$MFT` longer.
    fn grow_table<T: Disk>(&mut self, fs: &mut T) -> Result<()> {
        let mut inode = self.load_inode(fs, MFT_RECORD)?;
        let record_size = wide(self.record_size);
        // A record is always in one piece on the volume.
        let unit = (record_size / self.cluster_size).max(1);
        let step = (TABLE_STEP / self.cluster_size).max(unit);
        let hint = self.mft.next_lcn().unwrap_or(0);
        let found = self.clusters.take(fs, hint, step, unit, &(0..0))?;

        self.forget(found.start, found.end - found.start);
        let mut mft = self.mft.try_clone()?;
        let first = mft.length() * self.cluster_size / record_size;
        mft.push(Run {
            lcn: Some(found.start),
            length: found.end - found.start,
        })?;
        let size = mft.length() * self.cluster_size;
        let count = size / record_size;
        self.write_empty_records(fs, &mft, first..count)?;

        let bitmap = inode
            .find_mut(kind::BITMAP, &[])
            .map(|attribute| &mut attribute.body);
        let Some(Body::Mapped(bitmap)) = bitmap else {
            return Err(NtfsError::NotWritable {
                reason: "the bitmap of its $MFT has no clusters",
            });
        };
        let old_bitmap = bitmap.runs.try_clone()?;
        let bitmap_size = count.div_ceil(64) * 8;
        if bitmap_size > bitmap.size {
            let missing = bitmap_size
                .div_ceil(self.cluster_size)
                .saturating_sub(bitmap.runs.length());
            self.allocate(fs, &mut bitmap.runs, missing)?;
            // No record uses these bits yet.
            let start = bitmap.initialized.min(bitmap.size);
            let length = bitmap.runs.length() * self.cluster_size - start;
            bitmap.runs.clear(fs, self.cluster_size, start, length)?;
            bitmap.size = bitmap_size;
            bitmap.initialized = bitmap_size;
        }
        let new_bitmap = bitmap.runs.try_clone()?;
        if let Some(Body::Mapped(data)) = inode
            .find_mut(kind::DATA, &[])
            .map(|attribute| &mut attribute.body)
        {
            data.runs = mft.try_clone()?;
            data.size = size;
            data.initialized = size;
        }
        // The records after the first one would have to be in the part before the new one.
        if !self.fits(&inode) {
            return Err(NtfsError::DiskFull);
        }
        self.store_inode_as(fs, &mut inode, Rank::Table)?;

        let old_count = self.records.bits();
        self.records.grow(new_bitmap, count)?;
        let old_mft = core::mem::replace(&mut self.mft, mft);
        self.mft_before.get_or_insert(TableBefore {
            records: old_mft,
            bitmap: old_bitmap,
            count: old_count,
        });
        Ok(())
    }

    /// Fills new clusters of `$MFT` with records that nobody uses.
    fn write_empty_records<T: Disk>(
        &self,
        fs: &mut T,
        mft: &Runs,
        numbers: Range<u64>,
    ) -> Result<()> {
        let mut block = Vec::new();
        let mut first = numbers.start;
        for number in numbers.clone() {
            let start = block.len();
            let header = self.empty_header(number)?;
            super::bytes::append(&mut block, &header)?;
            super::bytes::append(&mut block, &u32::MAX.to_le_bytes())?;
            fsmnt_parser_core::memory::try_resize(&mut block, start + self.record_size)?;
            let record = &mut block[start..];
            put(
                record,
                24,
                &super::bytes::long(header.len() + 8).to_le_bytes(),
            );
            protect(record)?;
            if wide(block.len()) >= TABLE_STEP || number + 1 == numbers.end {
                let offset = first * wide(self.record_size);
                mft.write(fs, self.cluster_size, offset, &block)?;
                block.clear();
                first = number + 1;
            }
        }
        Ok(())
    }

    /// Marks a record as free. `data` is its content.
    pub(super) fn free_record(&mut self, number: u64, mut data: Vec<u8>) -> Result<()> {
        let flags = u16_at(&data, 22).unwrap_or(0) & !FLAG_IN_USE;
        put(&mut data, 22, &flags.to_le_bytes());
        let sequence = match u16_at(&data, 16).unwrap_or(0).wrapping_add(1) {
            0 => 1,
            sequence => sequence,
        };
        put(&mut data, 16, &sequence.to_le_bytes());
        self.stage.put_record(number, data, Rank::Free)?;
        self.next_record = self.next_record.min(number);
        self.records.release(number..number + 1)
    }

    /// Reads the whole value of an attribute of a system file, which has at most
    /// `limit` bytes.
    pub(super) fn load_value<T: Read + Seek>(
        &self,
        fs: &mut T,
        attribute: &Attribute,
        limit: u64,
    ) -> Result<Vec<u8>> {
        if attribute.size() > limit {
            return Err(NtfsError::FileTooLarge);
        }
        let mut value = try_zeroed(narrow(attribute.size())?)?;
        self.read_value(fs, attribute, 0, &mut value)?;
        Ok(value)
    }

    /// Reads a part of an attribute that is not compressed.
    pub(super) fn read_value<T: Read + Seek>(
        &self,
        fs: &mut T,
        attribute: &Attribute,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        let end = offset.checked_add(wide(data.len()));
        if end.is_none_or(|end| end > attribute.size()) {
            return Err(crate::io::ErrorKind::UnexpectedEof.into());
        }
        match &attribute.body {
            Body::Resident(value) => {
                let start = narrow(offset)?;
                data.copy_from_slice(&value[start..start + data.len()]);
                Ok(())
            }
            Body::Mapped(mapped) => {
                let valid = narrow(
                    mapped
                        .initialized
                        .saturating_sub(offset)
                        .min(wide(data.len())),
                )?;
                data[valid..].fill(0);
                mapped
                    .runs
                    .read(fs, self.cluster_size, offset, &mut data[..valid])
            }
        }
    }

    /// Fills a stream of the volume with one byte.
    pub(super) fn fill_stream<T: Disk>(
        &self,
        fs: &mut T,
        runs: &Runs,
        length: u64,
        byte: u8,
    ) -> Result<()> {
        let mut block = try_zeroed(64 * 1024)?;
        block.fill(byte);
        let mut places = Vec::new();
        runs.for_bytes(self.cluster_size, 0, length, |place, length| {
            Ok(try_push(&mut places, (place, length))?)
        })?;
        for (place, length) in places {
            if let Some(place) = place {
                fill_at(fs, place, length, &block)?;
            }
        }
        Ok(())
    }
}
