//! CRC-32C with the CPU instructions.
//!
//! An instruction has a latency of three cycles and a throughput of one in
//! each cycle. A long input thus runs in three lanes, whose states are then
//! combined.

use super::times_x;

/// Lane lengths in bytes. Three long lanes hold a 4 KiB block without its
/// checksum field, and three short lanes hold the ext4 superblock.
const LONG: usize = 1344;
const SHORT: usize = 336;

static LONG_SHIFT: Shift = Shift::new(LONG);
static SHORT_SHIFT: Shift = Shift::new(SHORT);

/// Adds `data` to `state`, or returns `None` if the CPU has no instruction
/// for CRC-32C.
#[cfg(target_arch = "x86_64")]
#[inline]
#[expect(
    unsafe_code,
    reason = "a call to a function with a target feature is unsafe outside of that feature"
)]
pub(super) fn update(state: u32, data: &[u8]) -> Option<u32> {
    cpufeatures::new!(sse42, "sse4.2");

    // SAFETY: the CPU has SSE4.2, the only feature that the function enables.
    sse42::get().then(|| unsafe { update_sse42(state, data) })
}

/// Adds `data` to `state`, or returns `None` if the CPU has no instruction
/// for CRC-32C.
#[cfg(target_arch = "aarch64")]
#[inline]
#[expect(
    unsafe_code,
    reason = "a call to a function with a target feature is unsafe outside of that feature"
)]
pub(super) fn update(state: u32, data: &[u8]) -> Option<u32> {
    // `cpufeatures` does not know the CRC extension.
    #[cfg(feature = "std")]
    let supported = std::arch::is_aarch64_feature_detected!("crc");
    #[cfg(not(feature = "std"))]
    let supported = cfg!(target_feature = "crc");

    // SAFETY: the CPU has the CRC extension, the only feature that the
    // function enables.
    supported.then(|| unsafe { update_crc(state, data) })
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the 64-bit instruction clears the upper half of its result"
)]
fn update_sse42(state: u32, data: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    update_with(
        state,
        data,
        |state, word| _mm_crc32_u64(u64::from(state), word) as u32,
        |state, byte| _mm_crc32_u8(state, byte),
    )
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
fn update_crc(state: u32, data: &[u8]) -> u32 {
    use core::arch::aarch64::{__crc32cb, __crc32cd};

    update_with(
        state,
        data,
        |state, word| __crc32cd(state, word),
        |state, byte| __crc32cb(state, byte),
    )
}

#[expect(
    clippy::inline_always,
    reason = "the closures hold the instructions and are inlined only into a function that enables them"
)]
#[inline(always)]
fn update_with(
    state: u32,
    data: &[u8],
    add_word: impl Fn(u32, u64) -> u32,
    add_byte: impl Fn(u32, u8) -> u32,
) -> u32 {
    let (state, data) = three_lanes::<LONG>(state, data, &LONG_SHIFT, &add_word);
    let (mut state, data) = three_lanes::<SHORT>(state, data, &SHORT_SHIFT, &add_word);
    let (words, tail) = data.as_chunks();
    for word in words {
        state = add_word(state, u64::from_le_bytes(*word));
    }
    for byte in tail {
        state = add_byte(state, *byte);
    }
    state
}

/// Adds each block of three lanes of `data` and returns the rest.
#[expect(
    clippy::inline_always,
    reason = "the closure holds the instruction and is inlined only into a function that enables it"
)]
#[inline(always)]
fn three_lanes<'a, const LANE: usize>(
    mut state: u32,
    mut data: &'a [u8],
    shift: &Shift,
    add_word: impl Fn(u32, u64) -> u32,
) -> (u32, &'a [u8]) {
    while data.len() >= 3 * LANE {
        let (first, rest) = data.split_at(LANE);
        let (second, rest) = rest.split_at(LANE);
        let (third, rest) = rest.split_at(LANE);
        let mut second_state = 0;
        let mut third_state = 0;
        for ((first, second), third) in first
            .as_chunks()
            .0
            .iter()
            .zip(second.as_chunks().0)
            .zip(third.as_chunks().0)
        {
            state = add_word(state, u64::from_le_bytes(*first));
            second_state = add_word(second_state, u64::from_le_bytes(*second));
            third_state = add_word(third_state, u64::from_le_bytes(*third));
        }
        state = shift.apply(shift.apply(state) ^ second_state) ^ third_state;
        data = rest;
    }
    (state, data)
}

/// Tables that add a fixed number of zero bytes to a state.
struct Shift([[u32; 256]; 4]);

impl Shift {
    const fn new(zero_bytes: usize) -> Self {
        // The most significant bit is the coefficient of `x^0`.
        let mut factor = 1 << 31;
        let mut square = 1 << 23;
        let mut exponent = zero_bytes;
        while exponent != 0 {
            if exponent & 1 == 1 {
                factor = multiply(factor, square);
            }
            square = multiply(square, square);
            exponent >>= 1;
        }

        let mut tables = [[0; 256]; 4];
        let mut position = 0;
        while position < 4 {
            let mut byte = 0_u32;
            while byte < 256 {
                tables[position][byte as usize] = multiply(byte << (8 * position), factor);
                byte += 1;
            }
            position += 1;
        }
        Self(tables)
    }

    #[inline]
    fn apply(&self, state: u32) -> u32 {
        let [a, b, c, d] = state.to_le_bytes().map(usize::from);
        self.0[0][a] ^ self.0[1][b] ^ self.0[2][c] ^ self.0[3][d]
    }
}

/// Multiplies two polynomials modulo the generator polynomial.
const fn multiply(left: u32, mut right: u32) -> u32 {
    let mut product = 0;
    let mut bit = 1 << 31;
    while bit != 0 {
        if left & bit != 0 {
            product ^= right;
        }
        right = times_x(right);
        bit >>= 1;
    }
    product
}
