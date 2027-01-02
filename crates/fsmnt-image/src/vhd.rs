//! The layer of a Microsoft VHD file.

pub(crate) mod fixed;
mod format;

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::{self, ReadAt};
use fsmnt_parser_core::memory::{Spare, try_zeroed};

use crate::util::{in_block, sector_run, to_u64};
use crate::{ImageError, ImageFormat, ImageLayer, LayerRead, ParentPath};

pub use fixed::VhdIdentity;
pub(crate) use format::FOOTER_SIZE;
use format::{DiskType, DynamicHeader, Footer, SECTOR_SIZE, be_u32};

const BAT_UNALLOCATED: u32 = u32::MAX;
const MAX_BAT_BYTES: usize = 64 * 1024 * 1024;

/// Why the structures of a VHD are not valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum VhdError {
    /// The footer breaks a rule of the format.
    #[error("invalid VHD footer: {0}")]
    InvalidFooter(&'static str),
    /// The header of a dynamic or a differencing disk breaks a rule of the format.
    #[error("invalid VHD dynamic header: {0}")]
    InvalidDynamicHeader(&'static str),
    /// A checksum does not match.
    #[error("invalid VHD {structure} checksum")]
    InvalidChecksum {
        /// The structure with the checksum.
        structure: &'static str,
    },
    /// The footer has a disk type that the format does not define.
    #[error("unsupported VHD disk type {0}")]
    UnsupportedDiskType(u32),
    /// The disk is dynamic or differencing, and the operation needs a fixed one.
    #[error("only a fixed VHD can be written, not a dynamic or a differencing one")]
    NotFixed,
    /// No VHD can have this length.
    #[error("a VHD cannot have {0} bytes: the length is a multiple of 512, up to 2 TiB")]
    InvalidLength(u64),
    /// A structure or a block is outside of the file.
    #[error("VHD structure offset or length is outside the container")]
    OutOfBounds,
}

/// A fixed, a dynamic or a differencing VHD file.
pub struct VhdLayer<R> {
    reader: R,
    length: u64,
    unique_id: [u8; 16],
    /// `None` for a fixed disk: its media is at the start of the file.
    blocks: Option<BlockTable>,
    parent: Option<Parent>,
}

struct Parent {
    unique_id: [u8; 16],
    paths: Vec<ParentPath>,
}

impl<R> fmt::Debug for VhdLayer<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VhdLayer")
            .field("length", &self.length)
            .field("is_fixed", &self.blocks.is_none())
            .field("is_differencing", &self.parent.is_some())
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> VhdLayer<R> {
    /// Reads the structures of a VHD.
    ///
    /// # Errors
    ///
    /// Returns an error if the reader fails or the structures are not valid.
    pub fn open(reader: R) -> Result<Self, ImageError> {
        let file_length = reader.size()?;
        let footer = Footer::load(&reader, file_length)?;
        let (blocks, parent) = if footer.disk_type == DiskType::Fixed {
            if footer.current_size > file_length.saturating_sub(to_u64(FOOTER_SIZE)) {
                return Err(VhdError::OutOfBounds.into());
            }
            (None, None)
        } else {
            let header = DynamicHeader::load(&reader, &footer, file_length)?;
            let blocks = BlockTable::load(&reader, &header, footer.current_size, file_length)?;
            let parent = if footer.disk_type == DiskType::Differencing {
                Some(Parent {
                    unique_id: header.parent_unique_id,
                    paths: header.parent_paths(&reader, file_length)?,
                })
            } else {
                None
            };
            (Some(blocks), parent)
        };
        Ok(Self {
            reader,
            length: footer.current_size,
            unique_id: footer.unique_id,
            blocks,
            parent,
        })
    }
}

impl<R: ReadAt> ImageLayer for VhdLayer<R> {
    const FORMAT: ImageFormat = ImageFormat::Vhd;

    fn disk_length(&self) -> u64 {
        self.length
    }

    fn parent_paths(&self) -> Option<&[ParentPath]> {
        self.parent.as_ref().map(|parent| &*parent.paths)
    }

    fn accepts_parent(&self, parent: &Self) -> bool {
        parent.length == self.length
            && self
                .parent
                .as_ref()
                .is_some_and(|expected| expected.unique_id == parent.unique_id)
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<LayerRead, ImageError> {
        if let Some(blocks) = &self.blocks {
            return blocks.read(&self.reader, offset, buffer);
        }
        self.reader.read_exact_at(offset, buffer)?;
        Ok(LayerRead::Filled(buffer.len()))
    }
}

/// The blocks of a dynamic or a differencing disk.
struct BlockTable {
    block_size: u64,
    /// The sector of each block, big-endian as in the file.
    entries: Vec<u8>,
    /// The length of a sector bitmap. In the file, it is before the data of the
    /// block.
    bitmap_length: usize,
    /// The bitmaps of the last requests.
    bitmaps: Spare<Bitmap>,
}

/// Tells which sectors a block holds.
struct Bitmap {
    block: usize,
    bytes: Vec<u8>,
}

impl BlockTable {
    fn load(
        reader: &impl ReadAt,
        header: &DynamicHeader,
        disk_length: u64,
        file_length: u64,
    ) -> Result<Self, ImageError> {
        let block_size = u64::from(header.block_size);
        let count = disk_length.div_ceil(block_size);
        if count > u64::from(header.max_table_entries) {
            return Err(VhdError::InvalidDynamicHeader(
                "BAT has too few entries for the virtual disk",
            )
            .into());
        }
        let length = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(4))
            .filter(|length| *length <= MAX_BAT_BYTES)
            .ok_or(VhdError::InvalidDynamicHeader(
                "BAT exceeds the supported in-memory limit",
            ))?;
        if header
            .table_offset
            .checked_add(to_u64(length))
            .is_none_or(|end| end > file_length)
        {
            return Err(VhdError::OutOfBounds.into());
        }
        let mut entries = try_zeroed(length)?;
        reader.read_exact_at(header.table_offset, &mut entries)?;

        let sectors = header.block_size.div_ceil(format::SECTOR_SIZE_U32);
        let bitmap_size = (sectors.div_ceil(8)).next_multiple_of(format::SECTOR_SIZE_U32);
        let data_end = file_length.saturating_sub(to_u64(FOOTER_SIZE));
        for entry in entries.as_chunks().0 {
            let end = block_offset(u32::from_be_bytes(*entry))
                .map_or(0, |start| start + u64::from(bitmap_size) + block_size);
            if end > data_end {
                return Err(VhdError::OutOfBounds.into());
            }
        }
        Ok(Self {
            block_size,
            entries,
            bitmap_length: usize::try_from(bitmap_size).map_err(|_| VhdError::OutOfBounds)?,
            bitmaps: Spare::new(),
        })
    }

    fn read(
        &self,
        reader: &impl ReadAt,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<LayerRead, ImageError> {
        let length = in_block(offset, buffer.len(), self.block_size);
        let block = usize::try_from(offset / self.block_size)
            .ok()
            .filter(|block| *block < self.entries.len() / 4)
            .ok_or(VhdError::OutOfBounds)?;
        let Some(bitmap_start) = block_offset(be_u32(&self.entries, block * 4)) else {
            return Ok(LayerRead::Absent(length));
        };
        let bitmap = self.bitmap(reader, block, bitmap_start)?;
        let disk_start = offset - offset % self.block_size;
        let run = sector_run(offset, length, SECTOR_SIZE, |offset| {
            is_set(&bitmap.bytes, (offset - disk_start) / SECTOR_SIZE)
        });
        self.bitmaps.put(bitmap);
        let (is_present, length) = run?;
        if !is_present {
            return Ok(LayerRead::Absent(length));
        }
        let data_start = bitmap_start + to_u64(self.bitmap_length);
        reader.read_exact_at(data_start + (offset - disk_start), &mut buffer[..length])?;
        Ok(LayerRead::Filled(length))
    }

    /// Returns the bitmap of a block, from a spare one or from the file.
    fn bitmap(&self, reader: &impl ReadAt, block: usize, start: u64) -> Result<Bitmap, ImageError> {
        let mut bitmap = match self.bitmaps.take() {
            Some(bitmap) if bitmap.block == block => return Ok(bitmap),
            Some(bitmap) => bitmap,
            None => Bitmap {
                block,
                bytes: try_zeroed(self.bitmap_length)?,
            },
        };
        reader.read_exact_at(start, &mut bitmap.bytes)?;
        bitmap.block = block;
        Ok(bitmap)
    }
}

/// Returns where a block starts in the file, with its bitmap first.
fn block_offset(entry: u32) -> Option<u64> {
    (entry != BAT_UNALLOCATED).then(|| u64::from(entry) * SECTOR_SIZE)
}

/// Returns whether the bitmap says that the block holds `sector`.
fn is_set(bitmap: &[u8], sector: u64) -> Result<bool, VhdError> {
    let byte = usize::try_from(sector / 8)
        .ok()
        .and_then(|index| bitmap.get(index))
        .ok_or(VhdError::OutOfBounds)?;
    Ok(byte & (0x80 >> (sector % 8)) != 0)
}

pub(crate) fn has_footer_signature(
    reader: &(impl ReadAt + ?Sized),
    length: u64,
) -> io::Result<bool> {
    let Some(start) = length.checked_sub(to_u64(FOOTER_SIZE)) else {
        return Ok(false);
    };
    let mut signature = [0; 8];
    reader.read_exact_at(start, &mut signature)?;
    Ok(signature == *format::FOOTER_SIGNATURE)
}

#[cfg(test)]
mod tests;
