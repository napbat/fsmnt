//! The layer of a Microsoft VHDX file.

mod bat;
mod format;
mod log;

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{Spare, try_zeroed};

use crate::util::{in_block, sector_run, to_u64};
use crate::{ImageError, ImageFormat, ImageLayer, LayerRead, ParentPath};
use bat::{BatEntry, PayloadBlockIndex, PayloadState, SectorBitmapState};
pub use format::Guid;
use format::{HEADER_REGION_SIZE, HEADER_SIZE, MIB, ParentLocator, Region, Regions};
use log::LogOverlay;

/// The first bytes of a VHDX file.
pub(crate) const SIGNATURE: [u8; 8] = *b"vhdxfile";

const BAT_ENTRY_SIZE: u64 = 8;
const SECTOR_BITMAP_BLOCK_SIZE: u64 = MIB;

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
/// yet. The layer replays them in memory and does not change the file.
pub struct VhdxLayer<R> {
    container: Container<R>,
    length: u64,
    data_write_guid: Guid,
    block_size: u64,
    logical_sector_size: u64,
    chunk_ratio: u64,
    regions: Regions,
    log_region: Option<Region>,
    /// Parts of the block table from the last requests.
    table_pages: Spare<Page>,
    /// Parts of the sector bitmaps from the last requests.
    bitmap_pages: Spare<Page>,
    parent: Option<ParentLocator>,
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
            overlay,
        };
        let length =
            usize::try_from(regions.metadata.length).map_err(|_| VhdxError::OutOfBounds)?;
        let mut metadata = try_zeroed(length)?;
        container.read(regions.metadata.offset, &mut metadata)?;
        let metadata = format::parse_metadata(&metadata)?;
        format::validate_bat_capacity(regions.bat, &metadata)?;
        Ok(Self {
            container,
            length: metadata.virtual_disk_size,
            data_write_guid: header.data_write_guid,
            block_size: u64::from(metadata.block_size),
            logical_sector_size: u64::from(metadata.logical_sector_size),
            chunk_ratio: format::chunk_ratio(&metadata)?,
            regions,
            log_region: (header.log_length != 0).then_some(Region {
                offset: header.log_offset,
                length: header.log_length,
            }),
            table_pages: Spare::new(),
            bitmap_pages: Spare::new(),
            parent: metadata.parent,
        })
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
        let block = PayloadBlockIndex(offset / self.block_size);
        let bitmap = self.read_bat_entry(block.sector_bitmap_bat_index(self.chunk_ratio)?)?;
        if bitmap.sector_bitmap_state()? != SectorBitmapState::Present {
            return Err(
                VhdxError::Invalid("partially-present VHDX block has no sector bitmap").into(),
            );
        }
        self.validate_allocated_block(bitmap.file_offset, SECTOR_BITMAP_BLOCK_SIZE)?;

        // One bitmap serves all blocks of a chunk.
        let sector_size = self.logical_sector_size;
        let disk_start = offset - offset % self.block_size;
        let chunk_start = disk_start - block.index_in_chunk(self.chunk_ratio) * self.block_size;
        with_page(&self.bitmap_pages, |page| {
            sector_run(offset, length, sector_size, |offset| {
                let sector = (offset - chunk_start) / sector_size;
                let [byte] = page.read(&self.container, bitmap.file_offset + sector / 8)?;
                Ok(byte & (1 << (sector % 8)) != 0)
            })
        })
    }

    fn read_bat_entry(&self, index: u64) -> Result<BatEntry, ImageError> {
        let start = index
            .checked_mul(BAT_ENTRY_SIZE)
            .filter(|start| start + BAT_ENTRY_SIZE <= u64::from(self.regions.bat.length))
            .ok_or(VhdxError::OutOfBounds)?;
        let bytes = with_page(&self.table_pages, |page| {
            page.read(&self.container, self.regions.bat.offset + start)
        })?;
        Ok(BatEntry::parse(u64::from_le_bytes(bytes))?)
    }

    /// Checks that a block is in the file, and not over a structure.
    fn validate_allocated_block(&self, offset: u64, length: u64) -> Result<(), VhdxError> {
        if offset
            .checked_add(length)
            .is_none_or(|end| end > self.container.overlay.effective_file_length())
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
        let entry = self.read_bat_entry(block.bat_index(self.chunk_ratio)?)?;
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

/// The length of a [`Page`].
const PAGE: usize = 4096;

/// A part of a table in the file.
struct Page {
    /// Where the part starts in the file. `None` if the bytes are not valid.
    start: Option<u64>,
    bytes: Vec<u8>,
}

impl Page {
    /// Returns a field of a table. The field is inside one page, because the
    /// tables start at a whole MiB and the length of a field divides the page.
    fn read<const N: usize>(
        &mut self,
        container: &Container<impl ReadAt>,
        offset: u64,
    ) -> Result<[u8; N], ImageError> {
        let inside = offset % to_u64(PAGE);
        let start = offset - inside;
        if self.start != Some(start) {
            self.start = None;
            container.read(start, &mut self.bytes)?;
            self.start = Some(start);
        }
        let field = usize::try_from(inside)
            .ok()
            .and_then(|inside| self.bytes.get(inside..)?.first_chunk());
        Ok(*field.ok_or(VhdxError::OutOfBounds)?)
    }
}

/// Lends a spare page to `work`.
fn with_page<T>(
    pages: &Spare<Page>,
    work: impl FnOnce(&mut Page) -> Result<T, ImageError>,
) -> Result<T, ImageError> {
    let mut page = match pages.take() {
        Some(page) => page,
        None => Page {
            start: None,
            bytes: try_zeroed(PAGE)?,
        },
    };
    let result = work(&mut page);
    pages.put(page);
    result
}

/// The file with the writes of its log in place.
struct Container<R> {
    reader: R,
    file_length: u64,
    overlay: LogOverlay,
}

impl<R: ReadAt> Container<R> {
    fn read(&self, offset: u64, buffer: &mut [u8]) -> Result<(), ImageError> {
        let end = offset.checked_add(to_u64(buffer.len()));
        if end.is_none_or(|end| end > self.overlay.effective_file_length()) {
            return Err(VhdxError::OutOfBounds.into());
        }
        // The log can make the file longer. The new part has zeros.
        let stored = self.file_length.saturating_sub(offset);
        let stored = usize::try_from(stored).map_or(buffer.len(), |left| left.min(buffer.len()));
        let (stored, added) = buffer.split_at_mut(stored);
        if !stored.is_empty() {
            self.reader.read_exact_at(offset, stored)?;
        }
        added.fill(0);
        self.overlay.patch(buffer, offset);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
