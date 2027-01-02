//! Access to the fields of the metadata.

use alloc::string::String;

use fsmnt_parser_core::memory::{OutOfMemory, try_string};

use crate::error::{Result, SpacesError, Structure, malformed};
use crate::guid::Guid;

/// The length of the headers, and the smallest sector.
pub(crate) const BLOCK: usize = 512;

/// A header.
pub(crate) type Block = [u8; BLOCK];

/// Reads `N` bytes at a fixed offset of a header.
///
/// The offsets of all callers are constants inside the header.
pub(crate) fn array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    *bytes[offset..]
        .first_chunk()
        .expect("the field is inside the header")
}

pub(crate) fn be_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(array(bytes, offset))
}

pub(crate) fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(array(bytes, offset))
}

pub(crate) fn be_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(array(bytes, offset))
}

/// The fields of a record, which have no fixed offset. The numbers are big endian.
pub(crate) struct Fields<'a> {
    rest: &'a [u8],
    structure: Structure,
}

impl<'a> Fields<'a> {
    pub(crate) const fn new(rest: &'a [u8], structure: Structure) -> Self {
        Self { rest, structure }
    }

    pub(crate) const fn error(&self, reason: &'static str) -> SpacesError {
        malformed(self.structure, reason)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (field, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or_else(|| self.error("a field is longer than the record"))?;
        self.rest = rest;
        Ok(field)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (field, rest) = self
            .rest
            .split_first_chunk()
            .ok_or_else(|| self.error("a field is longer than the record"))?;
        self.rest = rest;
        Ok(*field)
    }

    /// Takes a field that only some versions of the record have.
    pub(crate) fn when<T>(
        &mut self,
        is_there: bool,
        take: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<T>> {
        is_there.then(|| take(self)).transpose()
    }

    /// Checks that the record has no more bytes: then its version is the one that
    /// the fields belong to.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(self.error("it has more fields than its version"))
        }
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    pub(crate) fn guid(&mut self) -> Result<Guid> {
        self.array()
    }

    /// Takes a number that starts with its length in bytes.
    pub(crate) fn sized_u64(&mut self) -> Result<u64> {
        let length = usize::from(self.u8()?);
        if length > size_of::<u64>() {
            return Err(self.error("a number has more than 64 bits"));
        }
        let digits = self.take(length)?;
        Ok(digits
            .iter()
            .fold(0, |value, &digit| value << 8 | u64::from(digit)))
    }

    pub(crate) fn sized_u32(&mut self) -> Result<u32> {
        let value = self.sized_u64()?;
        u32::try_from(value).map_err(|_| self.error("a number has more than 32 bits"))
    }

    /// Takes a power of two that is stored as its exponent. All bits set means 0.
    pub(crate) fn power_of_two(&mut self) -> Result<u32> {
        match self.u8()? {
            0xFF => Ok(0),
            exponent => 1_u32
                .checked_shl(u32::from(exponent))
                .ok_or_else(|| self.error("a power of two has more than 32 bits")),
        }
    }

    /// Takes the bytes of a text: a number of UTF-16 units, and then the units.
    fn text_bytes(&mut self) -> Result<&'a [u8]> {
        let units = usize::from(self.u16()?);
        self.take(units * 2)
    }

    /// Takes a text, without the NUL at its end.
    pub(crate) fn text(&mut self) -> Result<String> {
        let (units, _) = self.text_bytes()?.as_chunks::<2>();
        let units = units.strip_suffix(&[[0, 0]]).unwrap_or(units);
        Ok(utf16_text(units)?)
    }

    pub(crate) fn skip_text(&mut self) -> Result<()> {
        self.text_bytes().map(drop)
    }

    /// Skips bytes that start with their number.
    pub(crate) fn skip_blob(&mut self) -> Result<()> {
        let length = self.u16()?;
        self.take(usize::from(length)).map(drop)
    }

    /// Takes `count` GUIDs.
    pub(crate) fn guids(&mut self, count: u32) -> Result<&'a [Guid]> {
        let length = usize::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(size_of::<Guid>()))
            .ok_or_else(|| self.error("a field is longer than the record"))?;
        let (guids, _) = self.take(length)?.as_chunks();
        Ok(guids)
    }
}

/// Makes a text from big-endian UTF-16. U+FFFD replaces a wrong unit.
fn utf16_text(units: &[[u8; 2]]) -> Result<String, OutOfMemory> {
    let units = units.iter().map(|unit| u16::from_be_bytes(*unit));
    let chars = char::decode_utf16(units);
    try_string(chars.map(|char| char.unwrap_or(char::REPLACEMENT_CHARACTER)))
}
