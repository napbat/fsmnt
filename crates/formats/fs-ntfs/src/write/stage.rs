//! The changed structures of one operation.
//!
//! An operation changes copies of the file records and of the index blocks. At
//! its end, [`Volume::commit`] writes them. An operation that fails before
//! that drops them, so the volume keeps its state.
//!
//! The order of the writes never gives one cluster to two files, and keeps each
//! name until the new one exists:
//!
//! 1. the bits of the new clusters and records,
//! 2. new records and index blocks, which nothing uses yet,
//! 3. the record of `$MFT`, if the table is longer now,
//! 4. file records, and index blocks that stay in their place,
//! 5. records that are free now, and then the bits of all that is free.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};

use super::bytes::{narrow, offset16, put, u16_at, wide, write_at};
use super::runs::Runs;
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek};
use crate::record::Record;
use crate::types::NtfsPosition;

/// When a changed structure goes to the volume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rank {
    New,
    Table,
    Record,
    Free,
}

const ORDER: [Rank; 4] = [Rank::New, Rank::Table, Rank::Record, Rank::Free];

#[derive(Debug)]
struct StagedRecord {
    number: u64,
    data: Vec<u8>,
    rank: Rank,
}

/// A block of a stream. The place of its first byte identifies it.
#[derive(Debug)]
struct StagedBlock {
    place: u64,
    /// The parts of the block: the place in the volume and the length.
    parts: Vec<(u64, usize)>,
    data: Vec<u8>,
    /// Whether the block has an update sequence.
    is_record: bool,
    rank: Rank,
}

#[derive(Debug, Default)]
pub(super) struct Stage {
    records: Vec<StagedRecord>,
    blocks: Vec<StagedBlock>,
    /// The places of blocks that the operation made free, and that the volume
    /// still uses.
    retired: Vec<u64>,
}

impl Stage {
    pub(super) fn clear(&mut self) {
        self.records.clear();
        self.blocks.clear();
        self.retired.clear();
    }

    pub(super) fn record(&self, number: u64) -> Option<&[u8]> {
        let record = self.records.iter().find(|record| record.number == number)?;
        Some(&record.data)
    }

    /// Stores the content of a record. A new one stays new.
    pub(super) fn put_record(&mut self, number: u64, data: Vec<u8>, rank: Rank) -> Result<()> {
        let mut records = self.records.iter_mut();
        if let Some(record) = records.find(|record| record.number == number) {
            record.data = data;
            if rank == Rank::Free || record.rank == Rank::Free {
                record.rank = rank;
            }
            return Ok(());
        }
        Ok(try_push(
            &mut self.records,
            StagedRecord { number, data, rank },
        )?)
    }

    fn block(&self, place: u64) -> Option<&StagedBlock> {
        self.blocks.iter().find(|block| block.place == place)
    }
}

/// Stores the update sequence in a record before it goes to the volume.
pub(super) fn protect(record: &mut [u8]) -> Result<()> {
    const SECTOR: usize = 512;

    let damaged = || NtfsError::Damaged {
        record: 0,
        reason: "its update sequence is invalid",
    };
    let start = offset16(record, 4).ok_or_else(damaged)?;
    let count = offset16(record, 6).ok_or_else(damaged)?;
    let sectors = count.saturating_sub(1);
    if sectors * SECTOR > record.len() || start + 2 * count > SECTOR - 2 {
        return Err(damaged());
    }
    let number = match u16_at(record, start).ok_or_else(damaged)?.wrapping_add(1) {
        0 | u16::MAX => 1,
        number => number,
    };
    put(record, start, &number.to_le_bytes());
    for sector in 0..sectors {
        let end = (sector + 1) * SECTOR - 2;
        let old = [record[end], record[end + 1]];
        put(record, start + 2 * (sector + 1), &old);
        put(record, end, &number.to_le_bytes());
    }
    Ok(())
}

/// Checks the signature of a record and takes its update sequence out.
pub(super) fn unprotect(data: Vec<u8>, place: u64, signature: &'static [u8]) -> Result<Vec<u8>> {
    let mut record = Record::new(data, NtfsPosition::new(place));
    let actual = record.signature()?;
    if actual != signature {
        return Err(NtfsError::InvalidFileSignature {
            position: record.position(),
            expected: signature,
            actual,
        });
    }
    record.fixup()?;
    Ok(record.into_data())
}

impl Volume {
    /// Reads `length` bytes of a stream, with the changes of this operation.
    /// `signature` is there if the block has an update sequence.
    pub(super) fn read_block<T: Read + Seek>(
        &self,
        fs: &mut T,
        runs: &Runs,
        offset: u64,
        length: usize,
        signature: Option<&'static [u8]>,
    ) -> Result<Vec<u8>> {
        let place = self.place(runs, offset)?;
        if let Some(block) = self
            .stage
            .block(place)
            .filter(|block| block.data.len() == length)
        {
            return Ok(try_to_vec(&block.data)?);
        }
        self.read_stored(fs, runs, offset, length, signature)
    }

    /// Reads a block as it is on the volume or in the cache.
    pub(super) fn read_stored<T: Read + Seek>(
        &self,
        fs: &mut T,
        runs: &Runs,
        offset: u64,
        length: usize,
        signature: Option<&'static [u8]>,
    ) -> Result<Vec<u8>> {
        let place = self.place(runs, offset)?;
        if let Some(data) = self.cache.get(place, length)? {
            return Ok(data);
        }
        let mut data = fsmnt_parser_core::memory::try_zeroed(length)?;
        runs.read(fs, self.cluster_size, offset, &mut data)?;
        if let Some(signature) = signature {
            data = unprotect(data, place, signature)?;
        }
        self.cache.put(place, try_to_vec(&data)?);
        Ok(data)
    }

    fn place(&self, runs: &Runs, offset: u64) -> Result<u64> {
        let run = runs.at(offset / self.cluster_size);
        run.and_then(|run| run.lcn)
            .map(|lcn| lcn * self.cluster_size + offset % self.cluster_size)
            .ok_or_else(|| crate::io::ErrorKind::UnexpectedEof.into())
    }

    /// Changes a block of a stream.
    pub(super) fn put_block(
        &mut self,
        runs: &Runs,
        offset: u64,
        data: Vec<u8>,
        is_record: bool,
        rank: Rank,
    ) -> Result<()> {
        let place = self.place(runs, offset)?;
        let mut blocks = self.stage.blocks.iter_mut();
        if let Some(block) = blocks.find(|block| block.place == place) {
            block.data = data;
            if block.rank != Rank::New {
                block.rank = rank;
            }
            return Ok(());
        }
        let mut parts = Vec::new();
        runs.for_bytes(
            self.cluster_size,
            offset,
            wide(data.len()),
            |place, length| {
                let place = place.ok_or(NtfsError::NotWritable {
                    reason: "a structure of it has a hole",
                })?;
                Ok(try_push(&mut parts, (place, narrow(length)?))?)
            },
        )?;
        let block = StagedBlock {
            place,
            parts,
            data,
            is_record,
            rank,
        };
        Ok(try_push(&mut self.stage.blocks, block)?)
    }

    /// Whether the operation itself took a block.
    pub(super) fn is_new_block(&self, runs: &Runs, offset: u64) -> bool {
        let block = self.place(runs, offset).ok();
        let block = block.and_then(|place| self.stage.block(place));
        block.is_some_and(|block| block.rank == Rank::New)
    }

    /// Forgets a block that is free at the end of the operation.
    pub(super) fn retire_block(&mut self, runs: &Runs, offset: u64) -> Result<()> {
        let place = self.place(runs, offset)?;
        if !self.is_new_block(runs, offset) {
            try_push(&mut self.stage.retired, place)?;
        }
        self.stage.blocks.retain(|block| block.place != place);
        Ok(())
    }

    /// Whether the volume uses a free block until the end of the operation.
    pub(super) fn is_retired(&self, runs: &Runs, offset: u64) -> bool {
        let place = self.place(runs, offset);
        place.is_ok_and(|place| self.stage.retired.contains(&place))
    }

    /// Writes all changes of the operation.
    ///
    /// This needs no memory, so only the source can make it fail.
    pub(super) fn commit<T: Disk>(&mut self, fs: &mut T) -> Result<()> {
        let result = self.write_changes(fs);
        if result.is_ok() {
            self.keep_changes();
        }
        self.stage.clear();
        self.mft_before = None;
        if let Err(error) = result {
            // The volume has a part of the changes.
            self.is_broken = self.reload(fs).is_err();
            return Err(error);
        }
        Ok(())
    }

    /// Puts the structures that are on the volume now into the cache.
    fn keep_changes(&mut self) {
        let mut stage = core::mem::take(&mut self.stage);
        for record in stage.records.drain(..) {
            let offset = record.number * wide(record.data.len());
            if let Ok(place) = self.place(&self.mft, offset) {
                self.keep(place, record.data, true);
            }
        }
        for block in stage.blocks.drain(..) {
            self.keep(block.place, block.data, block.is_record);
        }
        // The lists keep their memory for the next operation.
        self.stage = stage;
    }

    fn keep(&self, place: u64, data: Vec<u8>, is_record: bool) {
        let mut record = Record::new(data, NtfsPosition::new(place));
        if !is_record || record.fixup().is_ok() {
            self.cache.put(place, record.into_data());
        }
    }

    fn write_changes<T: Disk>(&mut self, fs: &mut T) -> Result<()> {
        self.clusters.store_taken(fs)?;
        self.records.store_taken(fs)?;
        for rank in ORDER {
            let Self {
                stage,
                mft,
                mirror,
                mirrored,
                cluster_size,
                ..
            } = &mut *self;
            for record in stage
                .records
                .iter_mut()
                .filter(|record| record.rank == rank)
            {
                protect(&mut record.data)?;
                let length = wide(record.data.len());
                mft.write(fs, *cluster_size, record.number * length, &record.data)?;
                if record.number < *mirrored {
                    mirror.write(fs, *cluster_size, record.number * length, &record.data)?;
                }
            }
            for block in stage.blocks.iter_mut().filter(|block| block.rank == rank) {
                if block.is_record {
                    protect(&mut block.data)?;
                }
                let mut rest = &block.data[..];
                for (place, length) in &block.parts {
                    let (part, after) = rest.split_at(*length);
                    write_at(fs, *place, part)?;
                    rest = after;
                }
            }
        }
        self.records.store_released(fs)?;
        self.clusters.store_released(fs)
    }

    /// Drops all changes of the operation.
    pub(super) fn roll_back(&mut self) {
        self.stage.clear();
        self.clusters.roll_back();
        self.records.roll_back();
        self.security_cache = None;
        if let Some(before) = self.mft_before.take() {
            self.mft = before.records;
            self.records.shrink(before.bitmap, before.count);
        }
    }
}
