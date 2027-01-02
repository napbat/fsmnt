//! Bounded reads that the formats share.

use alloc::string::String;

use fsmnt_parser_core::memory::OutOfMemory;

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

/// Returns whether the sector at `offset` is present, and how many of the next
/// `length` bytes have the same answer. So one read gets many sectors.
pub(crate) fn sector_run<E>(
    offset: u64,
    length: usize,
    sector_size: u64,
    mut is_present: impl FnMut(u64) -> Result<bool, E>,
) -> Result<(bool, usize), E> {
    let present = is_present(offset)?;
    let end = offset + to_u64(length);
    let mut next = offset - offset % sector_size + sector_size;
    while next < end && is_present(next)? == present {
        next += sector_size;
    }
    let run = usize::try_from(next.min(end) - offset).unwrap_or(length);
    Ok((present, run))
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use super::*;

    #[test]
    fn a_read_splits_at_blocks_and_at_changes_of_the_bitmap() {
        assert_eq!(in_block(1_000, 2_000, 1_024), 24);
        assert_eq!(in_block(1_024, 2_000, 1_024), 1_024);
        assert_eq!(in_block(1_024, 952, 1_024), 952);

        // The sectors 0 to 2 are present, and the sector 3 is not.
        let is_present = |offset| Ok::<_, Infallible>(offset / 512 < 3);
        for (offset, length, expected) in [
            (100, 4_000, (true, 1_436)),
            (100, 50, (true, 50)),
            (1_536, 4_000, (false, 4_000)),
        ] {
            assert_eq!(sector_run(offset, length, 512, is_present), Ok(expected));
        }
    }
}
