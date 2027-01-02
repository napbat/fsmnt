//! The layer of a Microsoft VHD file.

mod create;
pub(crate) mod footer;
mod format;
mod write;

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::{self, ReadAt};
use fsmnt_parser_core::memory::try_zeroed;

use crate::pages::Pages;
use crate::util::{BitOrder, bytes_of, in_block, read_or_zero, sectors, to_u64};
use crate::{ImageError, ImageFormat, ImageLayer, LayerRead, ParentPath};

pub use create::{NewVhd, NewVhdParent};
pub use footer::VhdIdentity;
pub(crate) use format::FOOTER_SIZE;
use format::{DiskType, DynamicHeader, Footer, SECTOR_SIZE, be_u32};
use write::Changes;

const BAT_UNALLOCATED: u32 = u32::MAX;
const MAX_BAT_BYTES: u64 = 64 * 1024 * 1024;
/// The length of a page of the table and of the bitmaps. Both start at a whole sector.
const PAGE: usize = 512;
/// The part of the table that the check at the open reads at once.
const TABLE_PART: usize = 64 * 1024;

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
    /// No VHD can have this length.
    #[error("a VHD cannot have {0} bytes: the length is a multiple of 512, up to 2 TiB")]
    InvalidLength(u64),
    /// The file has no place for another block: a block starts below 2 TiB.
    #[error("the VHD file is full")]
    Full,
    /// A structure or a block is outside of the file.
    #[error("VHD structure offset or length is outside the container")]
    OutOfBounds,
    /// Two blocks, or a block and a structure, have the same place in the file. It can be
    /// read, but a change of one would damage the other.
    #[error("VHD blocks or structures overlap, so the file cannot be changed")]
    Overlap,
}

/// A fixed, a dynamic or a differencing VHD file.
///
/// [`open`](Self::open) is for reading. For changes, use
/// [`open_for_changes`](Self::open_for_changes) or [`create`](Self::create).
pub struct VhdLayer<R> {
    reader: R,
    length: u64,
    unique_id: [u8; 16],
    /// `None` for a fixed disk: its media is at the start of the file.
    blocks: Option<BlockTable>,
    parent: Option<Parent>,
    changes: Option<Changes>,
}

struct Parent {
    unique_id: [u8; 16],
    modified: u32,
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
        Self::load(reader).map(|(layer, _)| layer)
    }

    /// Opens the file. Also returns what only a writer needs.
    fn load(reader: R) -> Result<(Self, FooterPlace), ImageError> {
        let file_length = reader.size()?;
        let (footer, bytes, is_at_end) = Footer::load(&reader, file_length)?;
        let (blocks, parent) = if footer.disk_type == DiskType::Fixed {
            if footer.current_size > file_length.saturating_sub(to_u64(FOOTER_SIZE)) {
                return Err(VhdError::OutOfBounds.into());
            }
            (None, None)
        } else {
            let header = DynamicHeader::load(&reader, &footer, file_length)?;
            let blocks = BlockTable::load(
                &reader,
                &header,
                footer.data_offset,
                footer.current_size,
                file_length,
            )?;
            let parent = if footer.disk_type == DiskType::Differencing {
                Some(Parent {
                    unique_id: header.parent_unique_id,
                    modified: header.parent_modified,
                    paths: header.parent_paths(&reader, file_length)?,
                })
            } else {
                None
            };
            (Some(blocks), parent)
        };
        let layer = Self {
            reader,
            length: footer.current_size,
            unique_id: footer.unique_id,
            blocks,
            parent,
            changes: None,
        };
        let place = FooterPlace {
            bytes,
            file_length,
            is_at_end,
        };
        Ok((layer, place))
    }
}

/// The footer of a file, and where it is.
struct FooterPlace {
    bytes: Vec<u8>,
    file_length: u64,
    is_at_end: bool,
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

    fn parent_modified(&self) -> Option<u32> {
        let parent = self.parent.as_ref()?;
        (parent.modified != 0).then_some(parent.modified)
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
    /// Where the dynamic header starts.
    header_offset: u64,
    block_size: u64,
    /// Where the table starts. It has the sector of each block.
    table_offset: u64,
    count: u64,
    /// The length of a sector bitmap. In the file, it is before the data of the
    /// block.
    bitmap_length: u64,
    table: Pages,
    bitmaps: Pages,
}

impl BlockTable {
    /// Finds the table, and checks that each block is in the file.
    fn load(
        reader: &impl ReadAt,
        header: &DynamicHeader,
        header_offset: u64,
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
        let length = count * 4;
        if length > MAX_BAT_BYTES {
            return Err(VhdError::InvalidDynamicHeader("BAT exceeds the supported limit").into());
        }
        if header
            .table_offset
            .checked_add(length)
            .is_none_or(|end| end > file_length)
        {
            return Err(VhdError::OutOfBounds.into());
        }
        let sectors = header.block_size.div_ceil(format::SECTOR_SIZE_U32);
        let bitmap_length = (sectors.div_ceil(8)).next_multiple_of(format::SECTOR_SIZE_U32);
        let table = Self {
            header_offset,
            block_size,
            table_offset: header.table_offset,
            count,
            bitmap_length: u64::from(bitmap_length),
            table: Pages::new(PAGE),
            bitmaps: Pages::new(PAGE),
        };
        let data_end = file_length.saturating_sub(to_u64(FOOTER_SIZE));
        let mut part = try_zeroed(TABLE_PART)?;
        let mut done = 0;
        while done < length {
            let part = &mut part[..in_block(done, TABLE_PART, length)];
            reader.read_exact_at(header.table_offset + done, part)?;
            for entry in part.as_chunks().0 {
                let end = block_offset(u32::from_be_bytes(*entry))
                    .map_or(0, |start| start + table.stored_length());
                if end > data_end {
                    return Err(VhdError::OutOfBounds.into());
                }
            }
            done += to_u64(part.len());
        }
        Ok(table)
    }

    /// Returns the length of a block in the file, with its bitmap.
    fn stored_length(&self) -> u64 {
        self.bitmap_length + self.block_size
    }

    /// Returns the page of the table with the entry of a block, and its place there.
    fn entry_place(&self, block: u64) -> Result<(u64, usize), VhdError> {
        if block >= self.count {
            return Err(VhdError::OutOfBounds);
        }
        Ok(self.table.locate(self.table_offset + block * 4))
    }

    /// Returns where a block starts in the file, if it is there.
    fn block(&self, reader: &impl ReadAt, block: u64) -> Result<Option<u64>, ImageError> {
        let (page, place) = self.entry_place(block)?;
        let entry = self
            .table
            .with(page, load_from(reader), |bytes| be_u32(bytes, place))?;
        Ok(block_offset(entry))
    }

    /// Returns whether the file holds the sector at `inside` of a block, and how many
    /// of the next `length` bytes have the same answer.
    fn run(
        &self,
        reader: &impl ReadAt,
        start: u64,
        inside: u64,
        length: usize,
    ) -> Result<(bool, usize), ImageError> {
        let wanted = sectors(inside, length, SECTOR_SIZE);
        let (is_present, count) =
            self.bitmaps
                .bit_run(load_from(reader), start, wanted, BitOrder::HighFirst)?;
        Ok((is_present, bytes_of(inside, length, count, SECTOR_SIZE)))
    }

    fn read(
        &self,
        reader: &impl ReadAt,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<LayerRead, ImageError> {
        let length = in_block(offset, buffer.len(), self.block_size);
        let Some(start) = self.block(reader, offset / self.block_size)? else {
            return Ok(LayerRead::Absent(length));
        };
        let inside = offset % self.block_size;
        let (is_present, length) = self.run(reader, start, inside, length)?;
        if !is_present {
            return Ok(LayerRead::Absent(length));
        }
        let data = start + self.bitmap_length + inside;
        read_or_zero(reader, data, &mut buffer[..length])?;
        Ok(LayerRead::Filled(length))
    }
}

/// Returns the function that reads a page.
fn load_from<R: ReadAt>(
    reader: &R,
) -> impl Fn(u64, &mut [u8]) -> Result<(), ImageError> + use<'_, R> {
    |start, bytes| Ok(read_or_zero(reader, start, bytes)?)
}

/// Returns where a block starts in the file, with its bitmap first.
fn block_offset(entry: u32) -> Option<u64> {
    (entry != BAT_UNALLOCATED).then(|| u64::from(entry) * SECTOR_SIZE)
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
