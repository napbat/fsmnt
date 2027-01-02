//! The sources of the volumes: images in the program, and a disk in memory.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use fsmnt_device::{ReadAt, WriteAt};
use fsmnt_parser_core::bytes::le_u64;
use fsmnt_parser_core::io::Result;
use spin::Mutex;

const BLOCK: usize = 4096;
/// The length of the image and the number of its blocks.
const HEADER: usize = 16;

/// Returns the image that `build.rs` made.
macro_rules! image {
    ($name:literal) => {
        $crate::kernel::image::Image(include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".img")))
    };
}
pub(super) use image;

/// An image without its empty blocks. A read stops at the end of a block, as one of a
/// device can do.
#[derive(Clone, Copy)]
pub(super) struct Image(pub(super) &'static [u8]);

impl Image {
    pub(super) fn length(self) -> u64 {
        le_u64(self.0, 0)
    }

    /// Returns the block `index`, or `None` if it is empty.
    fn block(self, index: u64) -> Option<&'static [u8]> {
        let count = usize::try_from(le_u64(self.0, 8)).expect("an index fits");
        let (indexes, blocks) = self.0[HEADER..].split_at(count * size_of::<u32>());
        let place = indexes
            .as_chunks()
            .0
            .binary_search_by_key(&index, |index| u32::from_le_bytes(*index).into())
            .ok()?;
        Some(&blocks[place * BLOCK..][..BLOCK])
    }

    fn to_vec(self) -> Vec<u8> {
        let mut bytes = vec![0; usize::try_from(self.length()).expect("the image fits")];
        self.read_exact_at(0, &mut bytes).expect("read the image");
        bytes
    }
}

impl ReadAt for Image {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let rest = usize::try_from(self.length().saturating_sub(offset)).unwrap_or(usize::MAX);
        let start = usize::try_from(offset % BLOCK as u64).expect("less than a block");
        let count = buffer.len().min(rest).min(BLOCK - start);
        let buffer = &mut buffer[..count];
        match self.block(offset / BLOCK as u64) {
            Some(block) => buffer.copy_from_slice(&block[start..start + count]),
            None => buffer.fill(0),
        }
        Ok(count)
    }

    fn size(&self) -> Result<u64> {
        Ok(self.length())
    }
}

/// A disk in memory. Each clone is the same disk.
#[derive(Clone)]
pub(super) struct Disk(Arc<Mutex<Box<[u8]>>>);

impl Disk {
    pub(super) fn new(image: Image) -> Self {
        Self(Arc::new(Mutex::new(image.to_vec().into())))
    }

    pub(super) fn copy(&self) -> Box<[u8]> {
        self.0.lock().clone()
    }

    pub(super) fn restore(&self, copy: &[u8]) {
        self.0.lock().copy_from_slice(copy);
    }
}

impl ReadAt for Disk {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.0.lock().read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.0.lock().size()
    }
}

impl WriteAt for Disk {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let mut bytes = self.0.lock();
        let place = usize::try_from(offset).ok();
        let Some(rest) = place.and_then(|place| bytes.get_mut(place..)) else {
            return Ok(0);
        };
        let count = rest.len().min(data.len());
        rest[..count].copy_from_slice(&data[..count]);
        Ok(count)
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}
