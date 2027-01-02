//! Writes to an unlocked volume.

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::memory::{Spare, try_zeroed};
use zeroize::Zeroizing;

use super::{Place, UnlockedVolume, clamp};
use crate::crypto::SectorCipher;
use crate::io::{self, ErrorKind, ReadAt, WriteAt};
use crate::{BitLockerError, Result};

/// The most bytes that one request to the device has.
const SCRATCH: usize = 64 * 1024;

/// An unlocked volume that can change. It takes only whole sectors, also for a read: put
/// a view for any bytes around it.
///
/// Each write encrypts its sectors as Windows does, and changes nothing else. Many
/// threads can read and write at the same time.
///
/// A write to the start of the volume goes to the backup area, because the header of
/// `BitLocker` is in its place. A write to the metadata of `BitLocker` is an error, and
/// then no byte of the request reaches the device.
pub struct WritableVolume<R> {
    volume: UnlockedVolume<R>,
    /// Buffers in which the writes encrypt, so that the data of the caller stays as it
    /// is.
    scratch: Spare<Zeroizing<Vec<u8>>>,
}

impl<R> fmt::Debug for WritableVolume<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableVolume")
            .field("volume", &self.volume)
            .finish_non_exhaustive()
    }
}

impl<R> UnlockedVolume<R> {
    /// Makes a volume that can change.
    ///
    /// It allocates the buffer for one write at a time, so such a write needs no more
    /// memory.
    ///
    /// A suspended volume can change, as in Windows: its data is encrypted in the same
    /// way, and a write does not touch the key that is on it in clear text.
    ///
    /// # Errors
    ///
    /// Returns `NotWritable` if Windows still encrypts or decrypts the volume, and for a
    /// layout that is not the usual one of Windows 7 and later. Returns `OutOfMemory`
    /// without memory for the buffer.
    pub fn into_writable(self) -> Result<WritableVolume<R>> {
        if let Some(reason) = self.metadata.obstacle() {
            return Err(BitLockerError::NotWritable { reason });
        }
        let scratch = Spare::new();
        scratch.put(Zeroizing::new(try_zeroed(SCRATCH)?));
        Ok(WritableVolume {
            volume: self,
            scratch,
        })
    }
}

impl<R> WritableVolume<R> {
    /// Returns the sector size in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u16 {
        self.volume.sector_size
    }

    /// Returns the length of the request at `offset` up to the end of the volume.
    fn length(&self, offset: u64, wanted: usize) -> io::Result<usize> {
        let length = clamp(wanted, self.volume.size.saturating_sub(offset));
        let sector = self.volume.sector_size;
        let is_whole =
            offset.is_multiple_of(u64::from(sector)) && length.is_multiple_of(usize::from(sector));
        if length != 0 && !is_whole {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(length)
    }

    /// Returns an error if a part of the request belongs to `BitLocker`.
    fn check_places(&self, offset: u64, length: usize) -> io::Result<()> {
        let end = offset + length as u64;
        let is_hidden = |area: &core::ops::Range<u64>| offset < area.end && area.start < end;
        if self.volume.hidden.iter().any(is_hidden) {
            let error = BitLockerError::MetadataArea { offset };
            return Err(ErrorKind::InvalidInput.with_error(error));
        }
        Ok(())
    }
}

impl<R: WriteAt> WritableVolume<R> {
    fn write_sectors(
        &self,
        scratch: &mut [u8],
        mut offset: u64,
        mut data: &[u8],
    ) -> io::Result<()> {
        while !data.is_empty() {
            let wanted = data.len().min(scratch.len());
            let (Place::Disk(place), length) = self.volume.place(offset, wanted as u64) else {
                return Err(ErrorKind::InvalidInput.into());
            };
            let (part, rest) = data.split_at(clamp(wanted, length));
            let sectors = &mut scratch[..part.len()];
            sectors.copy_from_slice(part);
            self.volume
                .for_each_sector(place, sectors, SectorCipher::encrypt);
            self.volume.reader.write_all_at(place, sectors)?;
            offset += length;
            data = rest;
        }
        Ok(())
    }
}

impl<R: ReadAt> ReadAt for WritableVolume<R> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.length(offset, buffer.len())?;
        self.volume.read_sectors(offset, &mut buffer[..length])?;
        Ok(length)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.volume.size)
    }
}

impl<R: WriteAt> WriteAt for WritableVolume<R> {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        let length = self.length(offset, data.len())?;
        if length == 0 {
            return Ok(0);
        }
        self.check_places(offset, length)?;
        let mut scratch = match self.scratch.take() {
            Some(scratch) => scratch,
            None => Zeroizing::new(try_zeroed(SCRATCH)?),
        };
        let result = self.write_sectors(&mut scratch, offset, &data[..length]);
        self.scratch.put(scratch);
        result?;
        Ok(length)
    }

    fn flush(&self) -> io::Result<()> {
        self.volume.reader.flush()
    }
}
