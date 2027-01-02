//! LZO1X streams, with and without the codes for runs of zeros.
//!
//! The format is from `Documentation/staging/lzo.rst` of Linux.

use super::cluster::Output;
use crate::DecompressionFault;

/// The shortest run of zeros that has a code.
const MIN_ZEROS: usize = 4;
/// The distance that a long match has in addition.
const FAR: usize = 16_384;
/// A match after many literals has this distance in addition.
const MIDDLE: usize = 2048;

/// How many literals came before an instruction. It selects its meaning.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Literals {
    None,
    Few,
    Many,
}

/// Decodes a stream, and returns the number of bytes in `output`.
pub(super) fn decompress(data: &[u8], output: &mut [u8]) -> Result<usize, DecompressionFault> {
    let mut output = Output::new(output);
    let mut input = Input(data);
    let mut has_zero_runs = false;
    if data.len() >= 5 && data[0] == 17 {
        has_zero_runs = data[1] != 0;
        input.take(2)?;
    }
    let mut before = Literals::None;
    if let Some(first @ 18..) = input.0.first() {
        let count = usize::from(first - 17);
        input.take(1)?;
        output.copy(input.take(count)?)?;
        before = if count < 4 {
            Literals::Few
        } else {
            Literals::Many
        };
    }
    loop {
        let code = input.byte()?;
        let low = usize::from(code);
        // The last two bits of an instruction are the number of literals after it.
        let after;
        match code {
            0..16 if before == Literals::None => {
                let length = input.length(low, 15)?.saturating_add(3);
                output.copy(input.take(length)?)?;
                before = Literals::Many;
                continue;
            }
            0..16 => {
                let distance = (usize::from(input.byte()?) << 2) + (low >> 2) + 1;
                if before == Literals::Many {
                    output.repeat(distance + MIDDLE, 3)?;
                } else {
                    output.repeat(distance, 2)?;
                }
                after = low & 3;
            }
            16..32 => {
                let high = low & 8;
                let operand = input.peek_u16();
                if has_zero_runs && high != 0 && operand.is_some_and(|at| at >> 2 == 0x3FFF) {
                    let [first, _, third] = input.take(3)? else {
                        return Err(DecompressionFault::Truncated);
                    };
                    output.fill_zeros((usize::from(*third) << 3 | low & 7) + MIN_ZEROS)?;
                    after = usize::from(first & 3);
                } else {
                    let length = input.length(low & 7, 7)?.saturating_add(2);
                    let operand = input.u16()?;
                    let distance = (high << 11) + (operand >> 2);
                    if distance == 0 {
                        // The end of the stream has a match of three bytes.
                        return if length == 3 && input.0.is_empty() {
                            Ok(output.len())
                        } else {
                            Err(DecompressionFault::Malformed)
                        };
                    }
                    output.repeat(distance + FAR, length)?;
                    after = operand & 3;
                }
            }
            32..64 => {
                let length = input.length(low & 31, 31)?.saturating_add(2);
                let operand = input.u16()?;
                output.repeat((operand >> 2) + 1, length)?;
                after = operand & 3;
            }
            64.. => {
                let distance = (usize::from(input.byte()?) << 3) + (low >> 2 & 7) + 1;
                output.repeat(distance, (low >> 5) + 1)?;
                after = low & 3;
            }
        }
        output.copy(input.take(after)?)?;
        before = if after == 0 {
            Literals::None
        } else {
            Literals::Few
        };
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

    fn peek_u16(&self) -> Option<usize> {
        let bytes = self.0.first_chunk()?;
        Some(usize::from(u16::from_le_bytes(*bytes)))
    }

    fn u16(&mut self) -> Result<usize, DecompressionFault> {
        let value = self.peek_u16().ok_or(DecompressionFault::Truncated)?;
        self.take(2)?;
        Ok(value)
    }

    /// A length of zero continues in the next bytes: each zero byte is 255, and the
    /// first other byte ends the length. `limit` is the largest short length.
    fn length(&mut self, short: usize, limit: usize) -> Result<usize, DecompressionFault> {
        if short != 0 {
            return Ok(short);
        }
        let mut length = limit;
        loop {
            match self.byte()? {
                0 => length = length.saturating_add(255),
                last => return Ok(length.saturating_add(usize::from(last))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn sample(length: u32) -> Vec<u8> {
        let bytes = (0..length).map(|index| {
            let word = index.wrapping_mul(0x9E37_79B1) >> 28;
            // Runs, short repetitions and noise.
            match index / 700 % 4 {
                0 => 0,
                1 => word.to_le_bytes()[0],
                2 => (index % 37).to_le_bytes()[0],
                _ => index.wrapping_mul(0x85EB_CA6B).to_le_bytes()[3],
            }
        });
        bytes.collect()
    }

    #[test]
    fn the_output_of_another_encoder_has_its_content() {
        for length in [1, 3, 17, 238, 239, 4096, 65_536, 200_000] {
            let content = sample(length);
            let data = lzokay::compress::compress(&content).expect("encode");
            let mut output = vec![0xAA; content.len()];
            assert_eq!(
                decompress(&data, &mut output),
                Ok(content.len()),
                "{length}"
            );
            assert!(output == content, "{length}");
        }
    }

    #[test]
    fn a_run_of_zeros_has_a_code() {
        // Version 1, the literals "abcd", 100 zeros and the literal "e", the end.
        let zeros = 100 - 4;
        let data = [
            &[17, 1, 21][..],
            b"abcd",
            &[0x18 | (zeros & 7), 0xFD, 0xFF, zeros >> 3, b'e'],
            &[17, 0, 0],
        ]
        .concat();
        let mut output = [1; 105];
        assert_eq!(decompress(&data, &mut output), Ok(105));
        assert_eq!(&output[..4], b"abcd");
        assert!(output[4..104].iter().all(|byte| *byte == 0));
        assert_eq!(output[104], b'e');
    }

    #[test]
    fn damaged_data_is_an_error() {
        let content = sample(5000);
        let data = lzokay::compress::compress(&content).expect("encode");
        let mut output = vec![0; content.len()];
        for length in 0..data.len() {
            assert!(
                decompress(&data[..length], &mut output).is_err(),
                "{length}"
            );
        }
        for index in 0..data.len() {
            let mut data = data.clone();
            data[index] ^= 0x55;
            // The result has no meaning. The decoder must only end.
            let _ = decompress(&data, &mut output);
        }
    }
}
