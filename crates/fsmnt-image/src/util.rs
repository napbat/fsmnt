//! Bounded reads that the formats share.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::io::{self, ReadAt};
use fsmnt_parser_core::memory::{OutOfMemory, sort_by_key, try_push};
use fsmnt_parser_core::{ErrorKind, io_error_kind};

pub(crate) fn to_u64(length: usize) -> u64 {
    u64::try_from(length).expect("a buffer length fits u64")
}

/// Returns how many of `length` bytes from `offset` are in the same block.
pub(crate) fn in_block(offset: u64, length: usize, block_size: u64) -> usize {
    let left = block_size - offset % block_size;
    usize::try_from(left).map_or(length, |left| left.min(length))
}

/// Decodes UTF-16 text. Returns `Ok(None)` if it is not valid.
pub(crate) fn decode_utf16(
    units: impl Iterator<Item = u16>,
) -> Result<Option<String>, OutOfMemory> {
    let mut text = String::new();
    for character in char::decode_utf16(units) {
        let Ok(character) = character else {
            return Ok(None);
        };
        text.try_reserve(character.len_utf8())?;
        text.push(character);
    }
    Ok(Some(text))
}

/// Which bit of a byte stands for its first sector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BitOrder {
    /// The most significant bit, as in a VHD.
    HighFirst,
    /// The least significant bit, as in a VHDX.
    LowFirst,
}

impl BitOrder {
    fn mask(self, bit: usize) -> u8 {
        match self {
            Self::HighFirst => 0x80 >> (bit % 8),
            Self::LowFirst => 1 << (bit % 8),
        }
    }
}

/// Returns the value of the bit `first`, and how many of the next `count` bits have
/// the same value. All of them are in `bytes`.
pub(crate) fn bit_run(bytes: &[u8], first: usize, count: usize, order: BitOrder) -> (bool, usize) {
    let is_set = |bit: usize| bytes[bit / 8] & order.mask(bit) != 0;
    let value = is_set(first);
    let whole = if value { 0xff } else { 0 };
    let mut run = 1;
    while run < count {
        let bit = first + run;
        if bit.is_multiple_of(8) && count - run >= 8 && bytes[bit / 8] == whole {
            run += 8;
        } else if is_set(bit) == value {
            run += 1;
        } else {
            break;
        }
    }
    (value, run)
}

pub(crate) fn set_bits(bytes: &mut [u8], first: usize, count: usize, order: BitOrder) {
    let mut bit = first;
    while bit < first + count {
        if bit.is_multiple_of(8) && first + count - bit >= 8 {
            bytes[bit / 8] = 0xff;
            bit += 8;
        } else {
            bytes[bit / 8] |= order.mask(bit);
            bit += 1;
        }
    }
}

/// The sectors of a block that a request touches: the first one, and their number.
pub(crate) fn sectors(offset: u64, length: usize, sector_size: u64) -> (u64, u64) {
    let first = offset / sector_size;
    let end = (offset + to_u64(length)).div_ceil(sector_size);
    (first, end - first)
}

/// Returns how many of `length` bytes from `offset` are in `count` sectors, the first
/// of which has `offset`.
pub(crate) fn bytes_of(offset: u64, length: usize, count: u64, sector_size: u64) -> usize {
    let held = count * sector_size - offset % sector_size;
    usize::try_from(held).map_or(length, |held| held.min(length))
}

/// Returns how many bytes of a write to a run of `length` bytes can go to the file.
/// A sector that the layer does not hold needs a write of the whole sector, so the
/// result is `None` for a part of one.
pub(crate) fn writable_bytes(
    is_present: bool,
    offset: u64,
    length: usize,
    sector_size: u64,
) -> Option<usize> {
    if is_present {
        return Some(length);
    }
    let sector = usize::try_from(sector_size).ok()?;
    let whole = length - length % sector;
    (offset.is_multiple_of(sector_size) && whole > 0).then_some(whole)
}

/// Fills `buffer` from `offset`. Bytes after the end of the file are zeros: a new
/// block is in the tables before the file has its whole length.
pub(crate) fn read_or_zero(
    reader: &impl ReadAt,
    mut offset: u64,
    mut buffer: &mut [u8],
) -> io::Result<()> {
    while !buffer.is_empty() {
        match reader.read_at(offset, buffer) {
            Ok(0) => {
                buffer.fill(0);
                return Ok(());
            }
            Ok(count) => {
                buffer = &mut buffer[count..];
                offset += to_u64(count);
            }
            Err(error) if io_error_kind(&error) == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn is_zero(bytes: &[u8]) -> bool {
    let (words, rest) = bytes.as_chunks::<16>();
    words.iter().all(|word| u128::from_ne_bytes(*word) == 0) && rest.iter().all(|byte| *byte == 0)
}

/// Returns random bytes from the host.
#[cfg(feature = "std")]
pub(crate) fn random_bytes() -> [u8; 16] {
    use std::hash::{BuildHasher as _, RandomState};
    use std::time::SystemTime;

    let now = SystemTime::now();
    let mut bytes = [0; 16];
    for (half, number) in bytes.as_chunks_mut().0.iter_mut().zip(0_u8..) {
        *half = RandomState::new().hash_one((now, number)).to_be_bytes();
    }
    bytes
}

/// Writes `value` to a field of a structure.
pub(crate) fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

/// The places of the parts of a file, to find out whether two parts have a byte in common.
///
/// The parts of a valid file are together not longer than the file. So the memory has a limit
/// that does not depend on a number in the file.
pub(crate) struct Places {
    parts: Vec<(u64, u64)>,
    left: u64,
}

impl Places {
    pub(crate) const fn new(file_length: u64) -> Self {
        Self {
            parts: Vec::new(),
            left: file_length,
        }
    }

    /// Adds a part. Returns `false` if the parts are now longer than the file, so that two
    /// of them overlap.
    pub(crate) fn add(&mut self, start: u64, length: u64) -> Result<bool, OutOfMemory> {
        let Some(left) = self.left.checked_sub(length) else {
            return Ok(false);
        };
        self.left = left;
        try_push(&mut self.parts, (start, length))?;
        Ok(true)
    }

    /// Returns whether two parts overlap.
    pub(crate) fn overlap(mut self) -> bool {
        sort_by_key(&mut self.parts, |part| part.0);
        self.parts
            .windows(2)
            .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_splits_at_blocks_and_sectors() {
        assert_eq!(in_block(1_000, 2_000, 1_024), 24);
        assert_eq!(in_block(1_024, 2_000, 1_024), 1_024);
        assert_eq!(in_block(1_024, 952, 1_024), 952);
        assert_eq!(sectors(500, 100, 512), (0, 2));
        assert_eq!(bytes_of(100, 4_000, 3, 512), 1_436);
        assert_eq!(bytes_of(100, 50, 3, 512), 50);
    }

    #[test]
    fn a_part_of_a_missing_sector_cannot_go_to_the_file() {
        for (is_present, offset, length, expected) in [
            (true, 100, 50, Some(50)),
            (false, 100, 5_000, None),
            (false, 1_024, 1_200, Some(1_024)),
            (false, 1_024, 500, None),
        ] {
            assert_eq!(writable_bytes(is_present, offset, length, 512), expected);
        }
    }
}
