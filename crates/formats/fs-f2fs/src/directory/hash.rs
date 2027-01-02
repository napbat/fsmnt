//! The hash of a name, and the blocks where a name with this hash can be.

use core::ops::Range;

/// A directory has at most this many levels.
const MAX_DEPTH: u32 = 63;
/// From this level on, a level has no more buckets than the one before.
const MAX_GROWTH: u32 = MAX_DEPTH / 2;

/// Returns the hash of a name: the TEA hash of ext3 with a fixed start value.
pub(super) fn tea_hash(name: &[u8]) -> u32 {
    let mut state = [0x6745_2301_u32, 0xEFCD_AB89];
    let mut rest = name;
    loop {
        // The low byte of the length fills the words.
        let padding = u32::from(rest.len().to_le_bytes()[0]) * 0x0101_0101;
        let mut words = [padding; 4];
        for (word, bytes) in words.iter_mut().zip(rest.chunks(4)) {
            for byte in bytes {
                *word = u32::from(*byte).wrapping_add(*word << 8);
            }
        }
        mix(&mut state, words);
        match rest.get(16..) {
            Some(after) if !after.is_empty() => rest = after,
            _ => return state[0],
        }
    }
}

/// Sixteen rounds of the Tiny Encryption Algorithm.
fn mix(state: &mut [u32; 2], [a, b, c, d]: [u32; 4]) {
    let [mut left, mut right] = *state;
    let mut sum = 0_u32;
    let half = |value: u32, sum: u32, first: u32, second: u32| {
        (value << 4).wrapping_add(first)
            ^ value.wrapping_add(sum)
            ^ (value >> 5).wrapping_add(second)
    };
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        left = left.wrapping_add(half(right, sum, a, b));
        right = right.wrapping_add(half(left, sum, c, d));
    }
    *state = [state[0].wrapping_add(left), state[1].wrapping_add(right)];
}

/// The blocks for a hash in each level of a directory.
pub(super) struct Buckets {
    hash: u32,
    directory_level: u32,
    depth: u32,
    level: u32,
    /// The first block of the level.
    start: u64,
}

impl Buckets {
    /// `directory_level` makes the first level of a directory larger, and `depth` is
    /// the number of levels.
    pub(super) fn new(hash: u32, directory_level: u8, depth: u32) -> Self {
        Self {
            hash,
            directory_level: u32::from(directory_level),
            depth: depth.min(MAX_DEPTH),
            level: 0,
            start: 0,
        }
    }
}

impl Iterator for Buckets {
    type Item = Range<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.level >= self.depth {
            return None;
        }
        let buckets = 1_u32 << (self.level + self.directory_level).min(MAX_GROWTH - 1);
        let blocks = if self.level < MAX_GROWTH { 2 } else { 4 };
        let first = self.start + u64::from(self.hash % buckets) * blocks;
        self.start += u64::from(buckets) * blocks;
        self.level += 1;
        Some(first..first + blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_level_starts_after_the_one_before() {
        let blocks: Vec<_> = Buckets::new(7, 0, 4).collect();
        assert_eq!(blocks, [0..2, 2 + 2..2 + 4, 6 + 6..6 + 8, 14 + 14..14 + 16]);
        let blocks: Vec<_> = Buckets::new(7, 2, 2).collect();
        assert_eq!(blocks, [6..8, 8 + 14..8 + 16]);
        assert_eq!(Buckets::new(u32::MAX, 255, u32::MAX).count(), 63);
    }
}
