//! LZ4 blocks without a frame.

use super::cluster::Output;
use crate::DecompressionFault;

const MIN_MATCH: usize = 4;

/// Decodes an LZ4 block, and returns the number of bytes in `output`.
pub(super) fn decompress(data: &[u8], output: &mut [u8]) -> Result<usize, DecompressionFault> {
    let mut output = Output::new(output);
    let mut input = Input(data);
    loop {
        let token = input.byte()?;
        let literals = input.length(token >> 4)?;
        output.copy(input.take(literals)?)?;
        // Only the last sequence has no match.
        if input.0.is_empty() {
            return Ok(output.len());
        }
        let distance = input.take(2)?;
        let distance = usize::from(distance[0]) | usize::from(distance[1]) << 8;
        let length = input.length(token & 15)?;
        output.repeat(distance, length.saturating_add(MIN_MATCH))?;
    }
}

struct Input<'d>(&'d [u8]);

impl<'d> Input<'d> {
    fn take(&mut self, length: usize) -> Result<&'d [u8], DecompressionFault> {
        let (taken, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(DecompressionFault::Truncated)?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, DecompressionFault> {
        Ok(self.take(1)?[0])
    }

    /// A length of 15 continues in the next bytes, up to the first that is not 255.
    fn length(&mut self, start: u8) -> Result<usize, DecompressionFault> {
        let mut length = usize::from(start);
        if start == 15 {
            loop {
                let byte = self.byte()?;
                length = length.saturating_add(usize::from(byte));
                if byte != u8::MAX {
                    break;
                }
            }
        }
        Ok(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_match_can_repeat_its_own_bytes() {
        let mut output = [0; 40];
        // "ab", then 33 bytes from a distance of 2, then "XYZ!!".
        let data = [&[0x2F, b'a', b'b', 2, 0, 14, 0x50][..], b"XYZ!!"].concat();
        assert_eq!(decompress(&data, &mut output), Ok(40));
        assert_eq!(
            &output[..35],
            b"ababababababababababababababababababa"[..35].as_ref()
        );
        assert_eq!(&output[35..], b"XYZ!!");
    }

    #[test]
    fn damaged_data_is_an_error() {
        let mut output = [0; 8];
        for data in [
            &[][..],
            &[0x10],
            &[0xF0, 255],
            &[0x10, b'a', 2, 0, 0],
            &[0x10, b'a', 0, 0, 0],
            &[0x1F, b'a', 1, 0, 255, 255, 0, 0],
            &[0x90, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ] {
            assert!(decompress(data, &mut output).is_err(), "{data:?}");
        }
    }
}
