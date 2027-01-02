//! CRC-32C (Castagnoli), the checksum of ext4, Btrfs and VHDX metadata.

// An `x86_64` target without SSE2 uses soft floats and cannot enable SSE4.2.
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    target_arch = "aarch64"
))]
mod hardware;

/// The generator polynomial in the reflected bit order.
const POLYNOMIAL: u32 = 0x82F6_3B78;

/// `SLICES[n][byte]` is the remainder of `byte` with `n` zero bytes after it.
static SLICES: [[u32; 256]; 8] = slices();

/// Returns whether a structure has the checksum that it states.
///
/// A build for a fuzzer (`--cfg fuzzing`, which `cargo fuzz` sets) accepts each value. Almost
/// all damage of a fuzzer would otherwise end here, and not reach the code after the check.
/// Each new comparison of a checksum uses this function.
#[must_use]
pub fn is_checksum<T: Copy + PartialEq>(actual: T, stated: T) -> bool {
    actual == stated || cfg!(fuzzing)
}

/// Returns the CRC-32C of `data`.
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(!0, data)
}

/// Adds `data` to the raw CRC-32C state `state` and returns the new state.
///
/// This is `__crc32c_le` of the Linux kernel: it does not invert the state.
/// The filesystems select the initial state and the final inversion.
///
/// The CPU instructions compute the state on `x86_64` with SSE4.2, and on
/// `aarch64` with the CRC extension. Without the `std` feature, `aarch64`
/// uses them only if the target enables the extension. Each other CPU uses
/// lookup tables.
#[inline]
#[must_use]
pub fn crc32c_update(state: u32, data: &[u8]) -> u32 {
    #[cfg(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        target_arch = "aarch64"
    ))]
    if let Some(state) = hardware::update(state, data) {
        return state;
    }
    software(state, data)
}

fn software(mut state: u32, data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<8>();
    for word in words {
        let word = u64::from_le_bytes(*word) ^ u64::from(state);
        let bytes = word.to_le_bytes().map(usize::from);
        state = SLICES[7][bytes[0]]
            ^ SLICES[6][bytes[1]]
            ^ SLICES[5][bytes[2]]
            ^ SLICES[4][bytes[3]]
            ^ SLICES[3][bytes[4]]
            ^ SLICES[2][bytes[5]]
            ^ SLICES[1][bytes[6]]
            ^ SLICES[0][bytes[7]];
    }
    for byte in tail {
        let [low, ..] = state.to_le_bytes();
        state = (state >> 8) ^ SLICES[0][usize::from(low ^ byte)];
    }
    state
}

const fn slices() -> [[u32; 256]; 8] {
    let mut slices = [[0; 256]; 8];
    let mut byte = 0_u32;
    while byte < 256 {
        let mut state = byte;
        let mut bit = 0;
        while bit < 8 {
            state = times_x(state);
            bit += 1;
        }
        slices[0][byte as usize] = state;
        byte += 1;
    }
    let mut slice = 1;
    while slice < 8 {
        let mut byte = 0;
        while byte < 256 {
            let state = slices[slice - 1][byte];
            slices[slice][byte] = (state >> 8) ^ slices[0][(state & 0xFF) as usize];
            byte += 1;
        }
        slice += 1;
    }
    slices
}

/// Multiplies `value` by `x` modulo the generator polynomial.
const fn times_x(value: u32) -> u32 {
    if value & 1 == 0 {
        value >> 1
    } else {
        (value >> 1) ^ POLYNOMIAL
    }
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use super::*;

    fn noise(length: u32) -> Vec<u8> {
        (0..length)
            .map(|index| index.wrapping_mul(0x9E37_79B1).to_le_bytes()[3])
            .collect()
    }

    #[test]
    fn check_value_of_the_crc_catalogue() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(!software(!0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn each_length_and_alignment_matches_the_reference_crate() {
        // The length passes two blocks of the widest hardware loop.
        let data = noise(9000);
        for length in (0..1100).chain(4000..4100).chain(8050..8100) {
            for start in [0, 1, 7] {
                let data = &data[start..start + length];
                let expected = crc32c::crc32c(data);
                assert_eq!(super::crc32c(data), expected, "{start}+{length}");
                assert_eq!(!software(!0, data), expected, "{start}+{length}");
            }
        }
    }

    #[test]
    fn a_split_input_gives_the_same_state() {
        let data = noise(5000);
        let whole = crc32c_update(0x1234_5678, &data);
        for split in [0, 1, 4, 1023, 4096, 5000] {
            let (first, second) = data.split_at(split);
            let state = crc32c_update(0x1234_5678, first);
            assert_eq!(crc32c_update(state, second), whole, "{split}");
        }
    }
}
