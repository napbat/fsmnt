//! A disk in memory that has only the pages with data.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::Arc;

use fsmnt_parser_core::io::{ReadAt, Result};

const PAGE: usize = 4096;

/// The type of the partition of a storage pool in a GPT.
pub const POOL_TYPE: [u8; 16] = [
    0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC, 0x2D,
];

/// A disk. A page that nobody wrote reads as zeros.
#[derive(Clone)]
pub struct Sparse {
    length: u64,
    /// The bytes of a logical sector.
    pub sector_size: u32,
    /// Copies of a disk share their pages.
    pages: BTreeMap<u64, Arc<[u8; PAGE]>>,
}

impl fmt::Debug for Sparse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sparse")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl Sparse {
    /// Makes an empty disk.
    #[must_use]
    pub const fn new(length: u64, sector_size: u32) -> Self {
        Self {
            length,
            sector_size,
            pages: BTreeMap::new(),
        }
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Splits a range at the pages: the page, the offset in it, and the length.
    fn pieces(offset: u64, length: usize) -> impl Iterator<Item = (u64, usize, usize)> {
        let mut done = 0;
        std::iter::from_fn(move || {
            (done < length).then(|| {
                let position = offset + done as u64;
                let within = usize::try_from(position % PAGE as u64).expect("below a page");
                let count = (PAGE - within).min(length - done);
                done += count;
                (position / PAGE as u64, within, count)
            })
        })
    }

    /// Writes a range, and adds the pages that are not there.
    ///
    /// # Panics
    ///
    /// Panics if the range is not on the disk.
    pub fn write(&mut self, offset: u64, mut bytes: &[u8]) {
        assert!(offset + bytes.len() as u64 <= self.length, "{offset:#x}");
        for (page, within, count) in Self::pieces(offset, bytes.len()) {
            let (piece, rest) = bytes.split_at(count);
            let page = self
                .pages
                .entry(page)
                .or_insert_with(|| Arc::new([0; PAGE]));
            Arc::make_mut(page)[within..][..count].copy_from_slice(piece);
            bytes = rest;
        }
    }

    /// Reads a range.
    ///
    /// # Panics
    ///
    /// Panics if the range is not on the disk.
    #[must_use]
    pub fn read(&self, offset: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        self.read_exact_at(offset, &mut bytes)
            .expect("the range is on the disk");
        bytes
    }

    /// Writes a raw image of the disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut file = File::create(path)?;
        file.set_len(self.length)?;
        for (offset, page) in self.pages() {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(page)?;
        }
        Ok(())
    }

    /// Returns the pages with data, each with its offset.
    pub fn pages(&self) -> impl Iterator<Item = (u64, &[u8; PAGE])> {
        let pages = self.pages.iter();
        pages.map(|(index, page)| (index * PAGE as u64, &**page))
    }

    /// Writes the protective MBR, and a GPT with one partition of the type `kind`.
    pub fn write_gpt(&mut self, kind: &[u8; 16], start: u64, length: u64) {
        let sector = u64::from(self.sector_size);
        let mut mbr = [0; 512];
        mbr[450] = 0xEE;
        mbr[454] = 1;
        mbr[510..].copy_from_slice(&[0x55, 0xAA]);
        self.write(0, &mbr);
        let mut header = [0; 92];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&2_u64.to_le_bytes());
        header[80..84].copy_from_slice(&128_u32.to_le_bytes());
        header[84..88].copy_from_slice(&128_u32.to_le_bytes());
        self.write(sector, &header);
        let mut entry = [0; 128];
        entry[..16].copy_from_slice(kind);
        entry[32..40].copy_from_slice(&(start / sector).to_le_bytes());
        entry[40..48].copy_from_slice(&((start + length) / sector - 1).to_le_bytes());
        // The first entry is empty. So the index of the entry is not the one of the
        // partition.
        self.write(2 * sector + 128, &entry);
    }
}

impl ReadAt for Sparse {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let rest = self.length.saturating_sub(offset);
        let length = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
        let mut buffer = &mut buffer[..length];
        for (page, within, count) in Self::pieces(offset, length) {
            let (piece, rest) = buffer.split_at_mut(count);
            match self.pages.get(&page) {
                Some(page) => piece.copy_from_slice(&page[within..][..count]),
                None => piece.fill(0),
            }
            buffer = rest;
        }
        Ok(length)
    }

    fn size(&self) -> Result<u64> {
        Ok(self.length)
    }
}
