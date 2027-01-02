//! Changes of a VHD file.
//!
//! The data of a block goes to the file at once, and its place in the tables stays in
//! memory until a flush. The flush stores the data, the bitmaps with the footer, and
//! then the table, and waits for the device after each of them. So the table never
//! leads to a block that the file does not have.

use alloc::vec::Vec;

use fsmnt_parser_core::io::WriteAt;
use fsmnt_parser_core::memory::try_zeroed;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::Mutex;

use super::format::{DYNAMIC_HEADER_SIZE, SECTOR_SIZE};
use super::{BAT_UNALLOCATED, BlockTable, FOOTER_SIZE, PAGE, VhdError, VhdLayer, load_from};
use crate::ImageError;
use crate::layer::{LayerWrite, ReadDisk, WritableLayer, complete_sector, with_lock};
use crate::pages::LIMIT;
use crate::util::{BitOrder, Places, in_block, is_zero, sectors, to_u64, writable_bytes};

/// The data of a new block starts at a multiple of this, which fits drives with large
/// sectors.
const ALIGNMENT: u64 = 4096;

/// What a file that takes changes needs.
pub(super) struct Changes {
    /// Where the next block can start. The footer belongs there.
    end: Mutex<u64>,
    /// Held while a block gets its place, and while a flush stores the tables.
    footer: Lock<FooterState>,
}

struct FooterState {
    bytes: Vec<u8>,
    /// Where the file has a valid footer now.
    place: Option<u64>,
    /// Whether the copy at the start of the file is the same.
    is_copied: bool,
}

impl<W: WriteAt> VhdLayer<W> {
    /// Opens a VHD for changes. This writes nothing yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or its structures are not valid, and
    /// [`VhdError::Overlap`] if two blocks have the same place.
    pub fn open_for_changes(file: W, locks: Locks) -> Result<Self, ImageError> {
        let (mut layer, footer) = Self::load(file)?;
        layer.check_blocks(footer.file_length)?;
        let end = if footer.is_at_end {
            footer.file_length - to_u64(FOOTER_SIZE)
        } else {
            // The end can have data that no table knows.
            footer.file_length.next_multiple_of(SECTOR_SIZE)
        };
        let mut copy = try_zeroed(FOOTER_SIZE)?;
        layer.reader.read_exact_at(0, &mut copy)?;
        layer.changes = Some(Changes {
            end: Mutex::new(end),
            footer: Lock::new(
                locks,
                LockRank::Image,
                FooterState {
                    is_copied: layer.blocks.is_none() || copy == footer.bytes,
                    bytes: footer.bytes,
                    place: footer.is_at_end.then_some(end),
                },
            )?,
        });
        Ok(layer)
    }

    /// Checks that no byte of the file belongs to two blocks, or to a block and a structure.
    /// A write to one of them would change the other one.
    fn check_blocks(&self, file_length: u64) -> Result<(), ImageError> {
        let Some(blocks) = &self.blocks else {
            return Ok(());
        };
        let mut places = Places::new(file_length);
        let is_free = places.add(0, to_u64(FOOTER_SIZE))?
            && places.add(blocks.header_offset, to_u64(DYNAMIC_HEADER_SIZE))?
            && places.add(blocks.table_offset, blocks.count * 4)?;
        let mut is_valid = is_free;
        for block in 0..blocks.count {
            if let Some(start) = blocks.block(&self.reader, block)? {
                is_valid &= places.add(start, blocks.stored_length())?;
            }
            if !is_valid {
                break;
            }
        }
        if is_valid && !places.overlap() {
            return Ok(());
        }
        Err(VhdError::Overlap.into())
    }

    /// Returns where a block starts in the file, and gives it a place if it has none. The
    /// caller has the lock.
    fn place_block(
        &self,
        blocks: &BlockTable,
        changes: &Changes,
        block: u64,
    ) -> Result<u64, ImageError> {
        // Another thread can have done it.
        if let Some(start) = blocks.block(&self.reader, block)? {
            return Ok(start);
        }
        let start = {
            let mut end = changes.end.lock();
            let data = (*end + blocks.bitmap_length).next_multiple_of(ALIGNMENT);
            let start = data - blocks.bitmap_length;
            if start / SECTOR_SIZE >= u64::from(BAT_UNALLOCATED) {
                return Err(VhdError::Full.into());
            }
            *end = start + blocks.stored_length();
            start
        };
        // The bitmap goes first, so that a flush never stores only the table. All
        // sectors of a disk without a parent are there: the new part of a file has
        // zeros.
        let fill = if self.parent.is_some() { 0 } else { 0xff };
        for page in (0..blocks.bitmap_length).step_by(PAGE) {
            blocks.bitmaps.replace(start + page, fill)?;
        }
        let sector = u32::try_from(start / SECTOR_SIZE).map_err(|_| VhdError::Full)?;
        let (page, place) = blocks.entry_place(block)?;
        blocks
            .table
            .change(page, load_from(&self.reader), |bytes| {
                bytes[place..place + 4].copy_from_slice(&sector.to_be_bytes());
            })?;
        Ok(start)
    }

    /// Writes the start of `data`. `held` has the lock if the caller took it.
    fn write(
        &self,
        offset: u64,
        data: &[u8],
        held: &mut Option<&mut FooterState>,
    ) -> Result<LayerWrite, ImageError> {
        let changes = self.changes.as_ref().ok_or(ImageError::OpenedReadOnly)?;
        let Some(blocks) = &self.blocks else {
            self.reader.write_all_at(offset, data)?;
            return Ok(LayerWrite::Written(data.len()));
        };
        let length = in_block(offset, data.len(), blocks.block_size);
        let block = offset / blocks.block_size;
        let start = match blocks.block(&self.reader, block)? {
            Some(start) => start,
            // The disk has zeros there already.
            None if self.parent.is_none() && is_zero(&data[..length]) => {
                return Ok(LayerWrite::Written(length));
            }
            None => with_lock(&changes.footer, held, |_| {
                self.place_block(blocks, changes, block)
            })?,
        };
        let inside = offset % blocks.block_size;
        let (is_present, length) = blocks.run(&self.reader, start, inside, length)?;
        let Some(length) = writable_bytes(is_present, inside, length, SECTOR_SIZE) else {
            return Ok(LayerWrite::WholeSectorNeeded);
        };
        let place = start + blocks.bitmap_length + inside;
        self.reader.write_all_at(place, &data[..length])?;
        if !is_present {
            blocks.bitmaps.set_bits(
                load_from(&self.reader),
                start,
                sectors(inside, length, SECTOR_SIZE),
                BitOrder::HighFirst,
            )?;
        }
        Ok(LayerWrite::Written(length))
    }
}

impl<W: WriteAt> WritableLayer for VhdLayer<W> {
    fn sector_size(&self) -> usize {
        PAGE
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<LayerWrite, ImageError> {
        let written = self.write(offset, data, &mut None)?;
        if let Some(blocks) = &self.blocks
            && (blocks.bitmaps.changed_count() >= LIMIT || blocks.table.changed_count() >= LIMIT)
        {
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
        let mut footer = changes.footer.lock();
        let mut held = Some(&mut *footer);
        complete_sector(self.sector_size(), offset, data, read, |offset, data| {
            self.write(offset, data, &mut held)
        })
    }

    fn flush(&self) -> Result<(), ImageError> {
        let (Some(changes), Some(blocks)) = (&self.changes, &self.blocks) else {
            return Ok(self.reader.flush()?);
        };
        let mut footer = changes.footer.lock();
        // A block gets its bitmap before its entry, so the copies go the other way.
        let table = blocks.table.changed()?;
        let bitmaps = blocks.bitmaps.changed()?;
        let end = *changes.end.lock();
        self.reader.flush()?;
        if table.is_empty() && bitmaps.is_empty() {
            return Ok(());
        }
        for page in &bitmaps {
            self.reader.write_all_at(page.start, &page.bytes)?;
        }
        if footer.place != Some(end) {
            self.reader.write_all_at(end, &footer.bytes)?;
            footer.place = Some(end);
        }
        if !footer.is_copied {
            self.reader.write_all_at(0, &footer.bytes)?;
            footer.is_copied = true;
        }
        self.reader.flush()?;
        if !table.is_empty() {
            for page in &table {
                self.reader.write_all_at(page.start, &page.bytes)?;
            }
            self.reader.flush()?;
        }
        blocks.bitmaps.mark_stored(&bitmaps);
        blocks.table.mark_stored(&table);
        Ok(())
    }

    /// A VHD has no mark for this, so it is the same as [`flush`](Self::flush).
    fn close(&mut self) -> Result<(), ImageError> {
        self.flush()
    }
}
