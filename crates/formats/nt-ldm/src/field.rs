//! Access to the big-endian fields of the metadata.

use alloc::string::String;

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string};

use crate::error::{LdmError, Result, Structure, malformed};

/// The length of a header structure, and the unit of the numbers in the records.
pub(crate) const BLOCK: usize = 512;

/// A header structure.
pub(crate) type Block = [u8; BLOCK];

/// Where the checksum of a private header or a table of contents is.
const CHECKSUM: core::ops::Range<usize> = 0x08..0x0C;

/// Reads `N` bytes at a fixed offset of a structure.
///
/// The offsets of all callers are constants inside a [`Block`].
pub(crate) fn array<const N: usize>(bytes: &Block, offset: usize) -> [u8; N] {
    *bytes[offset..]
        .first_chunk()
        .expect("the field is inside the block")
}

pub(crate) fn be_u16(bytes: &Block, offset: usize) -> u16 {
    u16::from_be_bytes(array(bytes, offset))
}

pub(crate) fn be_u32(bytes: &Block, offset: usize) -> u32 {
    u32::from_be_bytes(array(bytes, offset))
}

pub(crate) fn be_u64(bytes: &Block, offset: usize) -> u64 {
    u64::from_be_bytes(array(bytes, offset))
}

/// Returns the bytes before the first NUL.
pub(crate) fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

/// Returns a text that NUL bytes fill up.
pub(crate) fn padded_text(bytes: &[u8]) -> Result<String, OutOfMemory> {
    try_lossy_string(until_nul(bytes))
}

/// Checks the sum of all bytes except the checksum itself.
pub(crate) fn check_sum(block: &Block, structure: Structure) -> Result<()> {
    let sum = |bytes: &[u8]| bytes.iter().map(|&byte| u32::from(byte)).sum::<u32>();
    let actual = sum(block) - sum(&block[CHECKSUM]);
    if is_checksum(actual, be_u32(block, CHECKSUM.start)) {
        Ok(())
    } else {
        Err(LdmError::Checksum(structure))
    }
}

/// Reads a header structure into `block`.
///
/// All structures of a disk use one block, because a few of them are too much for
/// the stack of a kernel.
pub(crate) fn read_block<'b>(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    block: &'b mut Block,
) -> Result<&'b Block> {
    source.read_exact_at(offset, block)?;
    Ok(block)
}

/// The fields of a record, which have no fixed offset.
pub(crate) struct Fields<'a> {
    rest: &'a [u8],
    structure: Structure,
}

impl<'a> Fields<'a> {
    pub(crate) const fn new(rest: &'a [u8], structure: Structure) -> Self {
        Self { rest, structure }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (field, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or_else(|| self.error("a field is longer than the record"))?;
        self.rest = rest;
        Ok(field)
    }

    pub(crate) const fn error(&self, reason: &'static str) -> LdmError {
        malformed(self.structure, reason)
    }

    pub(crate) fn skip(&mut self, count: usize) -> Result<()> {
        self.take(count).map(drop)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (field, rest) = self
            .rest
            .split_first_chunk()
            .ok_or_else(|| self.error("a field is longer than the record"))?;
        self.rest = rest;
        Ok(*field)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// Takes a field that starts with its length.
    pub(crate) fn sized(&mut self) -> Result<&'a [u8]> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    pub(crate) fn sized_text(&mut self) -> Result<String> {
        Ok(try_lossy_string(self.sized()?)?)
    }

    pub(crate) fn sized_u64(&mut self) -> Result<u64> {
        let digits = self.sized()?;
        if digits.len() > size_of::<u64>() {
            return Err(self.error("a number has more than 64 bits"));
        }
        Ok(digits
            .iter()
            .fold(0, |value, &digit| value << 8 | u64::from(digit)))
    }

    pub(crate) fn sized_u32(&mut self) -> Result<u32> {
        let value = self.sized_u64()?;
        u32::try_from(value).map_err(|_| self.error("a number has more than 32 bits"))
    }

    /// Changes a number of blocks to bytes. The records always count in blocks of
    /// 512 bytes, also on a disk with larger sectors.
    pub(crate) fn bytes(&self, blocks: u64) -> Result<u64> {
        blocks
            .checked_mul(BLOCK as u64)
            .ok_or_else(|| self.error("a size does not fit 64 bits"))
    }
}
