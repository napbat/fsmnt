//! The GUIDs of the metadata.

use alloc::string::String;

use fsmnt_parser_core::memory::{OutOfMemory, try_string};

/// A GUID: 16 bytes in the order of its text. The databases store it like this.
pub(crate) type Guid = [u8; 16];

/// The positions of the hyphens in the text.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// The length of the text.
const TEXT_LENGTH: usize = 36;

/// Writes a GUID as text.
pub(crate) fn text(guid: Guid) -> Result<String, OutOfMemory> {
    let value = u128::from_be_bytes(guid);
    let mut shift = u128::BITS;
    try_string((0..TEXT_LENGTH).map(|position| {
        if HYPHENS.contains(&position) {
            return '-';
        }
        shift -= 4;
        let [digit, ..] = (value >> shift & 0xF).to_le_bytes();
        char::from_digit(u32::from(digit), 16).expect("the digit is below 16")
    }))
}

/// Returns the bytes of a GUID as a partition table and the logs of a virtual disk
/// store it: the first three numbers are little endian.
pub(crate) fn mixed_endian(mut guid: Guid) -> [u8; 16] {
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    guid
}
