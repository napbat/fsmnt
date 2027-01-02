//! The layer of a Microsoft VHDX file.

mod bat;
mod create;
mod format;
mod journal;
mod log;
mod write;

use core::fmt;

use fsmnt_parser_core::bytes::le_u64;
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::try_zeroed;
use spin::Mutex;

use crate::pages::Pages;
use crate::util::{BitOrder, bytes_of, in_block, read_or_zero, sectors, to_u64};
use crate::{ImageError, ImageFormat, ImageLayer, LayerRead, ParentPath};
use bat::{BatEntry, PayloadBlockIndex, PayloadState, SectorBitmapState};
pub use create::NewVhdx;
pub use format::Guid;
use format::{HEADER_REGION_SIZE, HEADER_SIZE, Header, MIB, ParentLocator, Region, Regions};
use log::LogOverlay;
use write::Changes;

/// The first bytes of a VHDX file.
pub(crate) const SIGNATURE: [u8; 8] = *b"vhdxfile";

const BAT_ENTRY_SIZE: u64 = 8;
const SECTOR_BITMAP_BLOCK_SIZE: u64 = MIB;
/// The length of a page of the tables, which is also the unit of the log.
const PAGE: usize = format::LOG_SECTOR_SIZE;

/// Why the structures of a VHDX are not valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum VhdxError {
    /// A structure breaks a rule of the format.
    #[error("invalid VHDX: {0}")]
    Invalid(&'static str),
    /// The file says that a reader must know a structure, and this crate does not.
    #[error("invalid VHDX: unknown required {structure} {guid}")]
    UnknownRequired {
        /// The type of the structure.
        structure: &'static str,
        /// The identifier of the structure.
        guid: Guid,
    },
    /// A checksum does not match.
    #[error("invalid {structure} CRC-32C checksum")]
    InvalidChecksum {
        /// The structure with the checksum.
        structure: &'static str,
    },
    /// A structure or a block is outside of the file.
    #[error("VHDX structure offset or length is outside the container")]
    OutOfBounds,
}

/// A fixed, a dynamic or a differencing VHDX file.
///
/// If the file was not closed cleanly, its log has writes that are not in place
/// yet. [`open`](Self::open) replays them in memory and does not change the file.
///
/// For changes, use [`open_for_changes`](Self::open_for_changes) or
/// [`create`](Self::create). The changes of the block table and of the sector bitmaps
/// go through the log.
pub struct VhdxLayer<R> {
    container: Container<R>,
    length: u64,
    disk_id: Guid,
    /// Changes with the content, so a differencing disk knows whether this is still
    /// its parent.
    data_write_guid: Guid,
    block_size: u64,
    logical_sector_size: u64,
    chunk_ratio: u64,
    regions: Regions,
    log_region: Option<Region>,
    table: Pages,
    bitmaps: Pages,
    parent: Option<ParentLocator>,
    changes: Option<Changes>,
}

impl<R> fmt::Debug for VhdxLayer<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VhdxLayer")
            .field("length", &self.length)
            .field("block_size", &self.block_size)
            .field("is_differencing", &self.parent.is_some())
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> VhdxLayer<R> {
    /// Reads the structures of a VHDX, and its log.
    ///
    /// # Errors
    ///
    /// Returns an error if the reader fails or the structures are not valid.
    pub fn open(reader: R) -> Result<Self, ImageError> {
        Self::load(reader).map(|(layer, _)| layer)
    }

    /// Opens the file. Also returns the header, which only a writer needs.
    fn load(reader: R) -> Result<(Self, Header), ImageError> {
        let file_length = reader.size()?;
        if file_length < HEADER_REGION_SIZE {
            return Err(
                VhdxError::Invalid("VHDX container is shorter than its header region").into(),
            );
        }
        let mut prefix = try_zeroed(HEADER_SIZE)?;
        reader.read_exact_at(0, &mut prefix)?;
        let header = format::parse_active_header(&prefix)?;
        let overlay = log::build_overlay(&reader, &header, file_length)?;
        overlay.patch(&mut prefix, 0);
        let regions = format::parse_regions(&prefix, overlay.effective_file_length())?;
        format::validate_layout(&header, regions, file_length)?;

        let container = Container {
            reader,
            file_length,
            end: Mutex::new(overlay.effective_file_length()),
            overlay,
        };
        let length =
            usize::try_from(regions.metadata.length).map_err(|_| VhdxError::OutOfBounds)?;
        let mut metadata = try_zeroed(length)?;
        container.read(regions.metadata.offset, &mut metadata)?;
        let metadata = format::parse_metadata(&metadata)?;
        format::validate_bat_capacity(regions.bat, &metadata)?;
        let layer = Self {
            container,
            length: metadata.virtual_disk_size,
            disk_id: metadata.disk_id,
            data_write_guid: header.data_write_guid,
            block_size: u64::from(metadata.block_size),
            logical_sector_size: u64::from(metadata.logical_sector_size),
            chunk_ratio: format::chunk_ratio(&metadata)?,
            regions,
            log_region: (header.log_length != 0).then_some(Region {
                offset: header.log_offset,
                length: header.log_length,
            }),
            table: Pages::new(PAGE),
            bitmaps: Pages::new(PAGE),
            parent: metadata.parent,
            changes: None,
        };
        Ok((layer, header))
    }

    /// Returns whether a partially present block holds the sector at `offset`, and
    /// how many of the next `length` bytes have the same answer. The data of the
    /// block starts at `data_start` in the file.
    fn partial_run(
        &self,
        data_start: u64,
        offset: u64,
        length: usize,
    ) -> Result<(bool, usize), ImageError> {
        if self.parent.is_none() {
            return Err(
                VhdxError::Invalid("non-differencing VHDX has a partially-present block").into(),
            );
        }
        self.validate_allocated_block(data_start, self.block_size)?;
        let map = self.sector_map(offset)?;
        let map = map.ok_or(VhdxError::Invalid(
            "partially-present VHDX block has no sector bitmap",
        ))?;
        let wanted = sectors(offset % self.chunk_size(), length, self.logical_sector_size);
        let (is_present, count) =
            self.bitmaps
                .bit_run(self.container.load(), map, wanted, BitOrder::LowFirst)?;
        let length = bytes_of(offset, length, count, self.logical_sector_size);
        Ok((is_present, length))
    }

    /// Returns where the bitmap for the chunk with `offset` starts in the file, if it is
    /// there. One bitmap serves all blocks of a chunk.
    fn sector_map(&self, offset: u64) -> Result<Option<u64>, ImageError> {
        let block = PayloadBlockIndex(offset / self.block_size);
        let entry = self.bat_entry(block.sector_bitmap_bat_index(self.chunk_ratio)?)?;
        if entry.sector_bitmap_state()? != SectorBitmapState::Present {
            return Ok(None);
        }
        self.validate_allocated_block(entry.file_offset, SECTOR_BITMAP_BLOCK_SIZE)?;
        Ok(Some(entry.file_offset))
    }

    /// Returns the number of bytes on the disk that one sector bitmap describes.
    fn chunk_size(&self) -> u64 {
        self.chunk_ratio * self.block_size
    }

    /// Returns the page of the table with an entry, and its place there.
    fn entry_place(&self, index: u64) -> Result<(u64, usize), VhdxError> {
        let start = index
            .checked_mul(BAT_ENTRY_SIZE)
            .filter(|start| start + BAT_ENTRY_SIZE <= u64::from(self.regions.bat.length))
            .ok_or(VhdxError::OutOfBounds)?;
        Ok(self.table.locate(self.regions.bat.offset + start))
    }

    fn bat_entry(&self, index: u64) -> Result<BatEntry, ImageError> {
        let (page, place) = self.entry_place(index)?;
        let raw = self
            .table
            .with(page, self.container.load(), |bytes| le_u64(bytes, place))?;
        Ok(BatEntry::parse(raw)?)
    }

    /// Checks that a block is in the file, and not over a structure.
    fn validate_allocated_block(&self, offset: u64, length: u64) -> Result<(), VhdxError> {
        if offset
            .checked_add(length)
            .is_none_or(|end| end > self.container.end())
        {
            return Err(VhdxError::OutOfBounds);
        }
        let mut is_over = offset < HEADER_REGION_SIZE;
        for region in [self.regions.bat, self.regions.metadata]
            .into_iter()
            .chain(self.log_region)
        {
            is_over |= region.overlaps(offset, length)?;
        }
        if is_over {
            return Err(VhdxError::Invalid(
                "allocated VHDX block overlaps container metadata",
            ));
        }
        Ok(())
    }
}

impl<R: ReadAt> ImageLayer for VhdxLayer<R> {
    const FORMAT: ImageFormat = ImageFormat::Vhdx;

    fn disk_length(&self) -> u64 {
        self.length
    }

    fn parent_paths(&self) -> Option<&[ParentPath]> {
        self.parent.as_ref().map(|parent| &*parent.paths)
    }

    fn accepts_parent(&self, parent: &Self) -> bool {
        parent.length == self.length
            && parent.logical_sector_size == self.logical_sector_size
            && self
                .parent
                .as_ref()
                .is_some_and(|locator| locator.linkage.contains(&parent.data_write_guid))
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<LayerRead, ImageError> {
        let length = in_block(offset, buffer.len(), self.block_size);
        let block = PayloadBlockIndex(offset / self.block_size);
        let entry = self.bat_entry(block.bat_index(self.chunk_ratio)?)?;
        let (is_present, length) = match entry.state {
            PayloadState::NotPresent => (false, length),
            PayloadState::Undefined | PayloadState::Zero | PayloadState::Unmapped => {
                buffer[..length].fill(0);
                return Ok(LayerRead::Filled(length));
            }
            PayloadState::FullyPresent => {
                self.validate_allocated_block(entry.file_offset, self.block_size)?;
                (true, length)
            }
            PayloadState::PartiallyPresent => {
                self.partial_run(entry.file_offset, offset, length)?
            }
        };
        if !is_present {
            return Ok(LayerRead::Absent(length));
        }
        let start = entry.file_offset + offset % self.block_size;
        self.container.read(start, &mut buffer[..length])?;
        Ok(LayerRead::Filled(length))
    }
}

/// The file with the writes of its log in place.
struct Container<R> {
    reader: R,
    /// The length of the file at the open.
    file_length: u64,
    /// Where the next block can start: the length with the log and with new blocks. The
    /// bytes after the real end of the file are zeros.
    end: Mutex<u64>,
    overlay: LogOverlay,
}

impl<R: ReadAt> Container<R> {
    fn end(&self) -> u64 {
        *self.end.lock()
    }

    fn read(&self, offset: u64, buffer: &mut [u8]) -> Result<(), ImageError> {
        let end = offset.checked_add(to_u64(buffer.len()));
        if end.is_none_or(|end| end > self.end()) {
            return Err(VhdxError::OutOfBounds.into());
        }
        // A file that is shorter than at the open is an error.
        let stored = self.file_length.saturating_sub(offset);
        let stored = usize::try_from(stored).map_or(buffer.len(), |left| left.min(buffer.len()));
        let (stored, added) = buffer.split_at_mut(stored);
        self.reader.read_exact_at(offset, stored)?;
        read_or_zero(&self.reader, offset + to_u64(stored.len()), added)?;
        self.overlay.patch(buffer, offset);
        Ok(())
    }

    /// Returns the function that reads a page.
    fn load(&self) -> impl Fn(u64, &mut [u8]) -> Result<(), ImageError> + use<'_, R> {
        |start, bytes| self.read(start, bytes)
    }
}

#[cfg(test)]
mod tests;
