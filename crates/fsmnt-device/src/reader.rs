//! Readers that map one window of a source: a partition, a medium that starts
//! inside its filesystem, a source with whole-sector access, and a source that
//! cannot deliver each sector.

mod leading_gap;
mod partition;
mod sector;
#[cfg(feature = "std")]
mod seek;
mod tolerant;

use fsmnt_parser_core::io::{self, ErrorKind};

pub use leading_gap::{AbsentHead, LeadingGapReader};
pub use partition::PartitionReader;
pub use sector::{SectorError, SectorReader, SectorWriter};
#[cfg(feature = "std")]
pub use seek::SeekSource;
pub use tolerant::{ReadSubstitutions, TolerantReader};

/// A position that a reader of this crate cannot have.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum RangeError {
    /// The offset on the source does not fit 64 bits.
    #[error("an offset on the source does not fit 64 bits")]
    Overflow,
}

impl From<RangeError> for io::Error {
    fn from(error: RangeError) -> Self {
        ErrorKind::InvalidInput.with_error(error)
    }
}

/// Returns how many of `wanted` bytes a request gets if only `remaining` are
/// left.
pub(crate) fn clamp(wanted: usize, remaining: u64) -> usize {
    usize::try_from(remaining).map_or(wanted, |remaining| remaining.min(wanted))
}

#[cfg(test)]
mod test_support {
    use alloc::vec::Vec;

    use fsmnt_parser_core::io::{ErrorKind, ReadAt, Result, WriteAt};
    use spin::Mutex;

    /// A disk in memory that refuses a request that is not for whole sectors.
    pub(crate) struct Memory {
        bytes: Mutex<Vec<u8>>,
        sector: u64,
    }

    impl Memory {
        pub(crate) fn new(bytes: &[u8], sector: u64) -> Self {
            Self {
                bytes: Mutex::new(bytes.to_vec()),
                sector,
            }
        }

        pub(crate) fn bytes(&self) -> Vec<u8> {
            self.bytes.lock().clone()
        }

        fn check(&self, offset: u64, length: usize) -> Result<usize> {
            if offset.is_multiple_of(self.sector) && (length as u64).is_multiple_of(self.sector) {
                usize::try_from(offset).map_err(|_| ErrorKind::InvalidInput.into())
            } else {
                Err(ErrorKind::InvalidInput.into())
            }
        }
    }

    impl ReadAt for Memory {
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
            self.check(offset, buffer.len())?;
            self.bytes.lock().read_at(offset, buffer)
        }

        fn size(&self) -> Result<u64> {
            self.bytes.lock().size()
        }
    }

    impl WriteAt for Memory {
        fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
            let start = self.check(offset, data.len())?;
            let mut bytes = self.bytes.lock();
            let rest = bytes.get_mut(start..).unwrap_or_default();
            let count = rest.len().min(data.len());
            rest[..count].copy_from_slice(&data[..count]);
            Ok(count)
        }

        fn flush(&self) -> Result<()> {
            Ok(())
        }
    }
}
