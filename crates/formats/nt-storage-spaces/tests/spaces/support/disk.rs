//! A disk in memory that has only the pages with data.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use fsmnt_parser_core::io::{ReadAt, Result};

const PAGE: usize = 4096;

#[derive(Clone)]
pub struct Sparse {
    length: u64,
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
    pub const fn new(length: u64, sector_size: u32) -> Self {
        Self {
            length,
            sector_size,
            pages: BTreeMap::new(),
        }
    }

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

    pub fn read(&self, offset: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        self.read_exact_at(offset, &mut bytes)
            .expect("the range is on the disk");
        bytes
    }

    /// Writes the protective MBR, and a GPT with one partition of a storage pool.
    pub fn write_gpt(&mut self, start: u64, length: u64) {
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
        entry[..16].copy_from_slice(&[
            0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E,
            0xFC, 0x2D,
        ]);
        entry[32..40].copy_from_slice(&(start / sector).to_le_bytes());
        entry[40..48].copy_from_slice(&((start + length) / sector - 1).to_le_bytes());
        // The first entry is a reserved partition, as on the disks of Windows.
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
