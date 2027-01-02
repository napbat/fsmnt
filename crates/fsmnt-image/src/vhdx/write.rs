//! Changes of a VHDX file.
//!
//! The data of a block goes to the file at once, and its place in the tables stays in
//! memory until a flush. The flush stores the data first, and then the tables through
//! the log.

use core::sync::atomic::{AtomicBool, Ordering};

use fsmnt_parser_core::io::WriteAt;
use fsmnt_parser_core::memory::try_zeroed;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::Mutex;

use super::bat::{BatEntry, PayloadBlockIndex, PayloadState, SectorBitmapState};
use super::journal::{Journal, extend};
use super::log::MAX_ENTRY_PAGES;
use super::{
    BAT_ENTRY_SIZE, Container, MIB, SECTOR_BITMAP_BLOCK_SIZE, VhdxError, VhdxLayer, format,
};
use crate::ImageError;
use crate::layer::{LayerWrite, ReadDisk, WritableLayer, complete_sector, with_lock};
use crate::pages::LIMIT;
use crate::util::{BitOrder, Places, in_block, is_zero, sectors, to_u64, writable_bytes};

/// A write to one of these blocks would change the other one.
const OVERLAP: VhdxError = VhdxError::Invalid("allocated VHDX blocks overlap");
/// The part of the table that the check at the open reads at once.
const TABLE_PART: usize = 64 * 1024;
/// The changes of the table that must wait for a flush. An entry for a block and the
/// one for its sector bitmap go to the file together, in one entry of the log. A new
/// block changes up to two pages.
const TABLE_LIMIT: usize = MAX_ENTRY_PAGES - 2;

/// What a file that takes changes needs.
pub(super) struct Changes {
    /// Whether the header says that the content changed.
    is_begun: AtomicBool,
    /// The part of the file that has its bytes, so that it does not end before the last
    /// block.
    extent: Mutex<u64>,
    /// Held while a block gets its place, and while the header or the log changes.
    journal: Lock<Journal>,
}

impl<W: WriteAt> VhdxLayer<W> {
    /// Opens a VHDX for changes. If its log has writes that are not in place yet, this
    /// puts them there.
    ///
    /// `random` makes the identifiers of the new content. Take new random bytes for each
    /// call, because a differencing disk knows its parent by them.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or changed, or if its structures are
    /// not valid. A file with a required structure that this crate does not know gives
    /// [`VhdxError::UnknownRequired`](crate::VhdxError::UnknownRequired).
    pub fn open_for_changes(file: W, locks: Locks, random: [u8; 16]) -> Result<Self, ImageError> {
        let (mut layer, mut header) = Self::load(file)?;
        let mut journal = Journal::open(&layer.container.reader, &header, random)?;
        if !header.log_guid.is_zero() {
            let Container {
                reader,
                file_length,
                overlay,
                ..
            } = layer.container;
            journal.replay(&reader, &overlay, file_length)?;
            (layer, header) = Self::load(reader)?;
            journal = Journal::open(&layer.container.reader, &header, random)?;
        }
        layer.check_table()?;
        let file_length = layer.container.file_length;
        let end = file_length
            .checked_next_multiple_of(MIB)
            .ok_or(VhdxError::OutOfBounds)?;
        *layer.container.end.get_mut() = end;
        layer.changes = Some(Changes {
            is_begun: AtomicBool::new(false),
            extent: Mutex::new(file_length),
            journal: Lock::new(locks, LockRank::Image, journal)?,
        });
        Ok(layer)
    }

    /// Checks that each block is in the file now, and that no two have the same place. A
    /// later check could take a wrong entry for one of the new blocks.
    fn check_table(&self) -> Result<(), ImageError> {
        let count = format::bat_entry_count(
            self.length,
            self.block_size,
            self.chunk_ratio,
            self.parent.is_some(),
        );
        let length = count * BAT_ENTRY_SIZE;
        let mut part = try_zeroed(TABLE_PART)?;
        let mut places = Places::new(self.container.end());
        let mut index = 0;
        while index < count {
            let done = index * BAT_ENTRY_SIZE;
            let part = &mut part[..in_block(done, TABLE_PART, length)];
            self.container.read(self.regions.bat.offset + done, part)?;
            for raw in part.as_chunks().0 {
                let entry = BatEntry::parse(u64::from_le_bytes(*raw))?;
                let is_bitmap = index % (self.chunk_ratio + 1) == self.chunk_ratio;
                let (size, is_present) = if is_bitmap {
                    let state = entry.sector_bitmap_state()?;
                    (
                        SECTOR_BITMAP_BLOCK_SIZE,
                        state == SectorBitmapState::Present,
                    )
                } else {
                    let is_present = matches!(
                        entry.state,
                        PayloadState::FullyPresent | PayloadState::PartiallyPresent
                    );
                    (self.block_size, is_present)
                };
                if entry.file_offset != 0 {
                    self.validate_allocated_block(entry.file_offset, size)?;
                }
                // A block that is not there can still have its old place.
                if is_present && !places.add(entry.file_offset, size)? {
                    return Err(OVERLAP.into());
                }
                index += 1;
            }
        }
        if places.overlap() {
            return Err(OVERLAP.into());
        }
        Ok(())
    }

    /// Says in the header that the content changes, before the first change.
    fn begin(&self, changes: &Changes, held: &mut Option<&mut Journal>) -> Result<(), ImageError> {
        if changes.is_begun.load(Ordering::Acquire) {
            return Ok(());
        }
        with_lock(&changes.journal, held, |journal| {
            if !changes.is_begun.load(Ordering::Acquire) {
                journal.begin(&self.container.reader)?;
                changes.is_begun.store(true, Ordering::Release);
            }
            Ok(())
        })
    }

    /// Returns the entry of a block that is in the file, and gives it a place if it has
    /// none.
    fn place_block(
        &self,
        changes: &Changes,
        journal: &mut Journal,
        block: PayloadBlockIndex,
    ) -> Result<BatEntry, ImageError> {
        if self.table.changed_count() >= TABLE_LIMIT {
            self.store_tables(changes, journal)?;
        }
        let index = block.bat_index(self.chunk_ratio)?;
        let entry = self.bat_entry(index)?;
        let state = match entry.state {
            // Another thread can have done it.
            PayloadState::FullyPresent | PayloadState::PartiallyPresent => return Ok(entry),
            PayloadState::NotPresent if self.parent.is_some() => {
                let map = block.sector_bitmap_bat_index(self.chunk_ratio)?;
                if self.bat_entry(map)?.sector_bitmap_state()? != SectorBitmapState::Present {
                    self.add_block(map, PayloadState::FullyPresent, SECTOR_BITMAP_BLOCK_SIZE)?;
                }
                PayloadState::PartiallyPresent
            }
            // The disk has zeros there, as the new part of a file.
            _ => PayloadState::FullyPresent,
        };
        self.add_block(index, state, self.block_size)
    }

    /// Gives a block the next place in the file. The caller has the lock.
    fn add_block(
        &self,
        index: u64,
        state: PayloadState,
        size: u64,
    ) -> Result<BatEntry, ImageError> {
        let (page, place) = self.entry_place(index)?;
        let entry = {
            let mut end = self.container.end.lock();
            let file_offset = *end;
            *end = end.checked_add(size).ok_or(VhdxError::OutOfBounds)?;
            BatEntry { state, file_offset }
        };
        self.table.change(page, self.container.load(), |bytes| {
            bytes[place..place + 8].copy_from_slice(&entry.to_raw().to_le_bytes());
        })?;
        Ok(entry)
    }

    /// Writes the data of a block.
    fn write_data(
        &self,
        changes: &Changes,
        held: &mut Option<&mut Journal>,
        offset: u64,
        data: &[u8],
    ) -> Result<(), ImageError> {
        let file = &self.container.reader;
        let end = offset + to_u64(data.len());
        let is_last = end == self.container.end();
        if is_last && *changes.extent.lock() < end {
            // A flush writes a zero there to make the file longer.
            with_lock(&changes.journal, held, |_| {
                file.write_all_at(offset, data)?;
                let mut extent = changes.extent.lock();
                *extent = end.max(*extent);
                Ok(())
            })
        } else {
            Ok(file.write_all_at(offset, data)?)
        }
    }

    /// Stores the data that is in the file, and then the tables that lead to it.
    fn store_tables(&self, changes: &Changes, journal: &mut Journal) -> Result<(), ImageError> {
        let file = &self.container.reader;
        let table = self.table.changed()?;
        let bitmaps = self.bitmaps.changed()?;
        if table.is_empty() && bitmaps.is_empty() {
            return Ok(file.flush()?);
        }
        let end = self.container.end();
        let length = *changes.extent.lock();
        if length < end {
            extend(file, end)?;
            *changes.extent.lock() = end;
        }
        file.flush()?;
        journal.store(file, &bitmaps, end)?;
        self.bitmaps.mark_stored(&bitmaps);
        journal.store(file, &table, end)?;
        self.table.mark_stored(&table);
        Ok(())
    }

    /// Writes the start of `data`. `held` has the lock if the caller took it.
    fn write(
        &self,
        offset: u64,
        data: &[u8],
        held: &mut Option<&mut Journal>,
    ) -> Result<LayerWrite, ImageError> {
        let changes = self.changes.as_ref().ok_or(ImageError::OpenedReadOnly)?;
        let length = in_block(offset, data.len(), self.block_size);
        let block = PayloadBlockIndex(offset / self.block_size);
        let mut entry = self.bat_entry(block.bat_index(self.chunk_ratio)?)?;
        let is_placed = matches!(
            entry.state,
            PayloadState::FullyPresent | PayloadState::PartiallyPresent
        );
        if !is_placed {
            let has_zeros = entry.state != PayloadState::NotPresent || self.parent.is_none();
            if has_zeros && is_zero(&data[..length]) {
                return Ok(LayerWrite::Written(length));
            }
        }
        self.begin(changes, held)?;
        if !is_placed {
            entry = with_lock(&changes.journal, held, |journal| {
                self.place_block(changes, journal, block)
            })?;
        }
        let inside = offset % self.block_size;
        let place = entry.file_offset + inside;
        if entry.state == PayloadState::FullyPresent {
            self.validate_allocated_block(entry.file_offset, self.block_size)?;
            self.write_data(changes, held, place, &data[..length])?;
            return Ok(LayerWrite::Written(length));
        }

        let (is_present, length) = self.partial_run(entry.file_offset, offset, length)?;
        let Some(length) = writable_bytes(is_present, offset, length, self.logical_sector_size)
        else {
            return Ok(LayerWrite::WholeSectorNeeded);
        };
        self.write_data(changes, held, place, &data[..length])?;
        if !is_present {
            let map = self.sector_map(offset)?.ok_or(VhdxError::OutOfBounds)?;
            let sectors = sectors(offset % self.chunk_size(), length, self.logical_sector_size);
            self.bitmaps
                .set_bits(self.container.load(), map, sectors, BitOrder::LowFirst)?;
        }
        Ok(LayerWrite::Written(length))
    }
}

impl<W: WriteAt> WritableLayer for VhdxLayer<W> {
    fn sector_size(&self) -> usize {
        usize::try_from(self.logical_sector_size).expect("a sector has at most 4096 bytes")
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<LayerWrite, ImageError> {
        let written = self.write(offset, data, &mut None)?;
        if self.bitmaps.changed_count() >= LIMIT {
            self.flush()?;
        }
        Ok(written)
    }

    fn complete_sector(
        &self,
        offset: u64,
        data: &[u8],
        read: &ReadDisk<'_>,
    ) -> Result<usize, ImageError> {
        let changes = self.changes.as_ref().ok_or(ImageError::OpenedReadOnly)?;
        let mut journal = changes.journal.lock();
        let mut held = Some(&mut *journal);
        complete_sector(self.sector_size(), offset, data, read, |offset, data| {
            self.write(offset, data, &mut held)
        })
    }

    fn flush(&self) -> Result<(), ImageError> {
        match &self.changes {
            Some(changes) => self.store_tables(changes, &mut changes.journal.lock()),
            None => Ok(self.container.reader.flush()?),
        }
    }

    fn close(&mut self) -> Result<(), ImageError> {
        self.flush()?;
        if let Some(changes) = &self.changes {
            changes.journal.lock().close(&self.container.reader)?;
            changes.is_begun.store(false, Ordering::Release);
        }
        Ok(())
    }
}
