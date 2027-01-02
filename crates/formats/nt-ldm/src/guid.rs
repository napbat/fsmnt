//! The GUIDs of the metadata: 16 bytes in the order of their text.

use alloc::string::String;

use fsmnt_parser_core::memory::{OutOfMemory, try_string};

/// The positions of the hyphens in the text.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];

/// The length of the text.
const TEXT_LENGTH: usize = 36;

/// Reads a GUID such as `06495a84-fbfd-11e1-8cf9-52540061f5db`.
pub(crate) fn parse(text: &[u8]) -> Option<[u8; 16]> {
    if text.len() != TEXT_LENGTH {
        return None;
    }
    let mut value = 0_u128;
    for (position, &byte) in text.iter().enumerate() {
        if HYPHENS.contains(&position) {
            if byte != b'-' {
                return None;
            }
        } else {
            value = value << 4 | u128::from(char::from(byte).to_digit(16)?);
        }
    }
    Some(value.to_be_bytes())
}

/// Writes a GUID as text.
pub(crate) fn text(guid: [u8; 16]) -> Result<String, OutOfMemory> {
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
