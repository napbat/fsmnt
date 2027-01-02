//! The bytes of an unlocked volume.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;

use fsmnt_parser_core::memory::{Spare, try_zeroed};
use zeroize::Zeroizing;

use crate::BitLockerMetadata;
use crate::crypto::SectorCipher;
use crate::io::{self, ErrorKind, ReadAt};

mod writable;

pub use writable::WritableVolume;

/// Returns the smaller one of a length in memory and a length on the disk.
fn clamp(length: usize, limit: u64) -> usize {
    usize::try_from(limit).map_or(length, |limit| limit.min(length))
}

/// Unlocked `BitLocker` volume: a [`ReadAt`] over the decrypted data.
///
/// Many threads can read it at the same time. A read of whole sectors goes to
/// the buffer of the caller, and the volume decrypts it there. Only the rest of
/// a sector at the two ends of a read goes through a small block of plaintext,
/// which the volume keeps for the next request and zeroizes on drop.
///
/// The metadata of `BitLocker` reads as zeros, as Windows shows it.
///
/// [`into_writable`](Self::into_writable) makes a volume that can change.
pub struct UnlockedVolume<R> {
    reader: R,
    metadata: BitLockerMetadata,
    cipher: SectorCipher,
    sector_size: u16,
    /// The size in bytes, in whole sectors.
    size: u64,
    /// The areas that belong to `BitLocker`, in whole sectors.
    hidden: [Range<u64>; 4],
    blocks: Spare<PlainBlock>,
}

/// Decrypted sectors for the reads that do not cover a whole sector.
struct PlainBlock {
    /// The offset of the first byte. `None` if the bytes are not valid.
    start: Option<u64>,
    /// As long as the sectors that were read.
    bytes: Zeroizing<Vec<u8>>,
}

/// Size of a [`PlainBlock`] in sectors, 4 KiB for the usual sector.
///
/// A parser reads the small records of one block one after the other.
const BLOCK_SECTORS: u64 = 8;

impl<R> fmt::Debug for UnlockedVolume<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVolume")
            .field("sector_size", &self.sector_size)
            .finish_non_exhaustive()
    }
}

impl<R> UnlockedVolume<R> {
    /// Returns the validated metadata associated with the unlocked view.
    #[must_use]
    pub fn metadata(&self) -> &BitLockerMetadata {
        &self.metadata
    }

    /// Returns the logical sector size used for decryption.
    #[must_use]
    pub fn sector_size(&self) -> u16 {
        self.sector_size
    }

    pub(crate) fn new(reader: R, metadata: BitLockerMetadata, cipher: SectorCipher) -> Self {
        Self {
            reader,
            sector_size: metadata.bytes_per_sector(),
            size: metadata.volume_size(),
            hidden: metadata.hidden_areas(),
            metadata,
            cipher,
            blocks: Spare::new(),
        }
    }

    /// Finds the sectors at `offset` on the disk, and how many bytes up to `length` lie
    /// there together.
    fn place(&self, offset: u64, mut length: u64) -> (Place, u64) {
        let moved = self.metadata.moved_length();
        if offset < moved {
            // The metadata is only valid if this sum fits.
            let place = self.metadata.boot_sectors_backup_offset() + offset;
            return (Place::Disk(place), length.min(moved - offset));
        }
        for area in &self.hidden {
            if area.contains(&offset) {
                return (Place::Hidden, length.min(area.end - offset));
            }
            if area.start > offset {
                length = length.min(area.start - offset);
            }
        }
        (Place::Disk(offset), length)
    }

    /// Calls `change` with the number and the bytes of each encrypted sector.
    /// `offset` is their place on the disk.
    fn for_each_sector(
        &self,
        offset: u64,
        sectors: &mut [u8],
        change: impl Fn(&SectorCipher, u64, &mut [u8]),
    ) {
        let ss = u64::from(self.sector_size);
        let encrypted_size = self.metadata.encrypted_volume_size();
        let sectors = sectors.chunks_exact_mut(usize::from(self.sector_size));
        for (number, sector) in (offset / ss..).zip(sectors) {
            if number * ss < encrypted_size {
                change(&self.cipher, number, sector);
            }
        }
    }
}

/// Where sectors of the volume are.
enum Place {
    /// At this offset of the disk.
    Disk(u64),
    /// Nowhere, because `BitLocker` uses this area.
    Hidden,
}

impl<R: ReadAt> UnlockedVolume<R> {
    /// Reads and decrypts whole sectors at `offset` into `buffer`.
    fn read_sectors(&self, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            let (place, length) = self.place(offset, buffer.len() as u64);
            let (part, rest) = buffer.split_at_mut(clamp(buffer.len(), length));
            match place {
                Place::Disk(place) => {
                    self.reader.read_exact_at(place, part)?;
                    self.for_each_sector(place, part, SectorCipher::decrypt);
                }
                Place::Hidden => part.fill(0),
            }
            offset += length;
            buffer = rest;
        }
        Ok(())
    }

    /// Copies bytes of one [`PlainBlock`] from `offset`, and returns their number.
    fn read_through_block(
        &self,
        block: &mut PlainBlock,
        offset: u64,
        buffer: &mut [u8],
    ) -> io::Result<usize> {
        let ss = u64::from(self.sector_size);
        let start = offset - offset % (BLOCK_SECTORS * ss);
        if block.start != Some(start) {
            block.start = None;
            let length = (BLOCK_SECTORS * ss).min(self.size - start);
            let length = usize::try_from(length).map_err(|_| ErrorKind::InvalidData)?;
            if block.bytes.capacity() < length {
                block.bytes = Zeroizing::new(try_zeroed(length)?);
            }
            block.bytes.resize(length, 0);
            self.read_sectors(start, &mut block.bytes)?;
            block.start = Some(start);
        }
        let skip = usize::try_from(offset - start).map_err(|_| ErrorKind::InvalidData)?;
        let bytes = &block.bytes[skip..];
        let count = bytes.len().min(buffer.len());
        buffer[..count].copy_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn read_parts(
        &self,
        block: &mut PlainBlock,
        mut offset: u64,
        mut buffer: &mut [u8],
    ) -> io::Result<()> {
        let ss = u64::from(self.sector_size);
        let sector_length = usize::from(self.sector_size);
        while !buffer.is_empty() {
            let whole = buffer.len() - buffer.len() % sector_length;
            let count = if offset.is_multiple_of(ss) && whole != 0 {
                self.read_sectors(offset, &mut buffer[..whole])?;
                whole
            } else {
                // Up to the next sector, so the rest can go to the buffer.
                let rest = sector_length - usize::try_from(offset % ss).unwrap_or(0);
                let length = rest.min(buffer.len());
                self.read_through_block(block, offset, &mut buffer[..length])?
            };
            offset += count as u64;
            buffer = &mut buffer[count..];
        }
        Ok(())
    }
}

impl<R: ReadAt> ReadAt for UnlockedVolume<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let length = clamp(buffer.len(), self.size.saturating_sub(offset));
        if length == 0 {
            return Ok(0);
        }
        let mut block = self.blocks.take().unwrap_or_else(|| PlainBlock {
            start: None,
            bytes: Zeroizing::new(Vec::new()),
        });
        let result = self.read_parts(&mut block, offset, &mut buffer[..length]);
        self.blocks.put(block);
        result?;
        Ok(length)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }
}

#[cfg(test)]
mod tests;
