//! The headers and the log of a VHDX that changes.
//!
//! The log of one file has two halves. An entry fills the start of a half, and the
//! next one goes to the other half. So a new entry never damages the one before it.
//! Each entry is a sequence of its own: the tables get its pages before the log gets
//! the next one.

use alloc::vec::Vec;

use fsmnt_parser_core::io::WriteAt;
use fsmnt_parser_core::memory::try_zeroed;

use super::VhdxError;
use super::format::{
    ACTIVE_HEADER_SIZE, Guid, HEADER_OFFSETS, Header, LOG_SECTOR_SIZE, REGION_TABLE1_OFFSET,
    checksum,
};
use super::log::{LogOverlay, MAX_ENTRY_PAGES, NewEntry, OverlayRun, new_entry};
use crate::ImageError;
use crate::pages::ChangedPage;
use crate::util::{put, to_u64};

/// Limits the zeros that a log can write to a multiple of the length of the file.
const ZERO_FACTOR: u64 = 16;

/// Identifiers that no other file has, from random bytes of the caller.
pub(super) struct Identifiers(u128);

impl Identifiers {
    pub(super) const fn new(random: [u8; 16]) -> Self {
        Self(u128::from_le_bytes(random))
    }

    pub(super) fn next(&mut self) -> Guid {
        let guid = Guid(self.0.to_le_bytes());
        self.0 = self.0.wrapping_add(1);
        if guid.is_zero() { self.next() } else { guid }
    }
}

/// The header and the log of an open file.
pub(super) struct Journal {
    /// The bytes of the current header.
    header: Vec<u8>,
    sequence: u64,
    /// Where the newer copy of the header is in the file, as an index.
    place: usize,
    log_offset: u64,
    /// The length of one half of the log.
    half: u32,
    identifiers: Identifiers,
    /// The identifier of the log in the header, if the log has an entry.
    log_guid: Option<Guid>,
    entries: u64,
}

impl Journal {
    /// Reads the header. The log has no entries that are not in place yet.
    pub(super) fn open(
        file: &impl WriteAt,
        header: &Header,
        random: [u8; 16],
    ) -> Result<Self, ImageError> {
        if header.log_length == 0 {
            return Err(VhdxError::Invalid("VHDX has no log, so it cannot change").into());
        }
        let mut bytes = try_zeroed(ACTIVE_HEADER_SIZE)?;
        file.read_exact_at(to_u64(header.offset), &mut bytes)?;
        Ok(Self {
            header: bytes,
            sequence: header.sequence,
            place: usize::from(header.offset == HEADER_OFFSETS[1]),
            log_offset: header.log_offset,
            half: header.log_length / 2,
            identifiers: Identifiers::new(random),
            log_guid: None,
            entries: 0,
        })
    }

    /// Writes the header to both of its places, one after the other.
    fn store_header(&mut self, file: &impl WriteAt) -> Result<(), ImageError> {
        for _ in HEADER_OFFSETS {
            let sequence = self.sequence.checked_add(1).ok_or(VhdxError::Invalid(
                "VHDX header sequence has no next number",
            ))?;
            put(&mut self.header, 8, &sequence.to_le_bytes());
            let sum = checksum(&self.header, 4);
            put(&mut self.header, 4, &sum.to_le_bytes());
            let place = 1 - self.place;
            file.write_all_at(to_u64(HEADER_OFFSETS[place]), &self.header)?;
            file.flush()?;
            self.place = place;
            self.sequence = sequence;
        }
        Ok(())
    }

    /// Tells other programs that the content is a new one. This comes before the first
    /// change, so a differencing disk of the old content does not accept the new one.
    pub(super) fn begin(&mut self, file: &impl WriteAt) -> Result<(), ImageError> {
        for field in [16, 32] {
            put(&mut self.header, field, &self.identifiers.next().0);
        }
        self.store_header(file)
    }

    /// Stores pages of the tables through the log. The device has the blocks that they
    /// lead to, and the file has `file_length` bytes.
    pub(super) fn store(
        &mut self,
        file: &impl WriteAt,
        pages: &[ChangedPage],
        file_length: u64,
    ) -> Result<(), ImageError> {
        for pages in pages.chunks(MAX_ENTRY_PAGES) {
            let log_guid = match self.log_guid {
                Some(guid) => guid,
                None => self.identifiers.next(),
            };
            let offset = if self.entries.is_multiple_of(2) {
                0
            } else {
                self.half
            };
            let new = NewEntry {
                log_guid,
                sequence: self.entries + 1,
                offset,
                file_length,
            };
            let entry = new_entry(&new, pages)?;
            file.write_all_at(self.log_offset + u64::from(offset), &entry)?;
            file.flush()?;
            if self.log_guid.is_none() {
                put(&mut self.header, 48, &log_guid.0);
                self.log_guid = Some(log_guid);
                self.store_header(file)?;
            }
            self.entries += 1;
            for page in pages {
                file.write_all_at(page.start, &page.bytes)?;
            }
            file.flush()?;
        }
        Ok(())
    }

    /// Says that no program must replay the log. All of its pages are in place.
    pub(super) fn close(&mut self, file: &impl WriteAt) -> Result<(), ImageError> {
        if self.log_guid.is_some() {
            self.remove_log(file)?;
        }
        Ok(())
    }

    fn remove_log(&mut self, file: &impl WriteAt) -> Result<(), ImageError> {
        put(&mut self.header, 48, &Guid::ZERO.0);
        self.store_header(file)?;
        self.log_guid = None;
        Ok(())
    }

    /// Puts the writes of a log in place. A crash during this leaves the log as it is,
    /// so the next program starts again.
    pub(super) fn replay(
        &mut self,
        file: &impl WriteAt,
        overlay: &LogOverlay,
        file_length: u64,
    ) -> Result<(), ImageError> {
        let end = overlay.effective_file_length();
        let mut left = file_length.saturating_mul(ZERO_FACTOR);
        for run in overlay.runs() {
            let (offset, length) = match run {
                OverlayRun::Data { offset, bytes } => (*offset, to_u64(bytes.len())),
                OverlayRun::Zero { offset, length } => (*offset, *length),
            };
            let run_end = offset.checked_add(length);
            if offset < to_u64(REGION_TABLE1_OFFSET) || run_end.is_none_or(|run_end| run_end > end)
            {
                return Err(VhdxError::Invalid(
                    "a VHDX log entry is for a place outside the tables",
                )
                .into());
            }
            match run {
                OverlayRun::Data { bytes, .. } => file.write_all_at(offset, bytes)?,
                OverlayRun::Zero { .. } => {
                    // The file gets its new part with zeros below, unless an earlier run
                    // made it longer already.
                    let length = length.min(file.size()?.saturating_sub(offset));
                    left = left
                        .checked_sub(length)
                        .ok_or(VhdxError::Invalid("a VHDX log writes too many zeros"))?;
                    write_zeros(file, offset, length)?;
                }
            }
        }
        extend(file, end)?;
        file.flush()?;
        self.remove_log(file)
    }
}

/// Makes the file at least `length` bytes long.
pub(super) fn extend(file: &impl WriteAt, length: u64) -> Result<(), ImageError> {
    if file.size()? < length {
        file.write_all_at(length - 1, &[0])?;
    }
    Ok(())
}

fn write_zeros(file: &impl WriteAt, mut offset: u64, length: u64) -> Result<(), ImageError> {
    let zeros = try_zeroed(LOG_SECTOR_SIZE)?;
    let end = offset + length;
    while offset < end {
        let count = usize::try_from(end - offset).map_or(zeros.len(), |left| left.min(zeros.len()));
        file.write_all_at(offset, &zeros[..count])?;
        offset += to_u64(count);
    }
    Ok(())
}
