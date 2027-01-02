//! An image in memory that several readers and writers share.

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use fsmnt_parser_core::io::{ReadAt, Result, WriteAt};

/// An image in memory that the test can open again.
#[derive(Clone)]
pub struct SharedImage(Arc<RwLock<Vec<u8>>>);

impl SharedImage {
    /// Makes an image from its bytes.
    #[must_use]
    pub fn new(image: Vec<u8>) -> Self {
        Self(Arc::new(RwLock::new(image)))
    }
}

impl ReadAt for SharedImage {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).size()
    }
}

impl WriteAt for SharedImage {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let mut bytes = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let start = usize::try_from(offset)
            .expect("a small image")
            .min(bytes.len());
        let length = data.len().min(bytes.len() - start);
        bytes[start..start + length].copy_from_slice(&data[..length]);
        Ok(length)
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

impl fmt::Debug for SharedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedImage").finish_non_exhaustive()
    }
}
