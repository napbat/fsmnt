//! Who uses the clusters of deleted files.
//!
//! FAT and exFAT keep the entry of a deleted file, but free its clusters. So a parser must
//! compare the clusters with the ones that other files use.

use alloc::vec::Vec;

use crate::memory::{OutOfMemory, sort_by_key};

/// The clusters that files use now, with a fast count for a range.
#[derive(Debug, Default)]
pub struct ClusterUsage {
    words: Vec<u64>,
    /// The clusters in use before each word.
    before: Vec<u32>,
}

impl ClusterUsage {
    /// Makes the usage of `count` clusters. `is_used` tells it for each of them, in order.
    ///
    /// # Errors
    ///
    /// Returns the error of `is_used`, or an error if there is no memory.
    pub fn new<E: From<OutOfMemory>>(
        count: u32,
        mut is_used: impl FnMut(u32) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let length = count.div_ceil(u64::BITS) as usize;
        let mut usage = Self::default();
        usage
            .words
            .try_reserve_exact(length)
            .and_then(|()| usage.before.try_reserve_exact(length))
            .map_err(OutOfMemory::from)?;
        let mut before = 0;
        for start in (0..count).step_by(u64::BITS as usize) {
            let mut word = 0;
            for bit in 0..u64::BITS.min(count - start) {
                word |= u64::from(is_used(start + bit)?) << bit;
            }
            usage.words.push(word);
            usage.before.push(before);
            before += word.count_ones();
        }
        Ok(usage)
    }

    /// Counts the clusters in use before `end`.
    fn count(&self, end: u32) -> u32 {
        let index = (end / u64::BITS) as usize;
        let Some(word) = self.words.get(index) else {
            let last = self.words.last().zip(self.before.last());
            return last.map_or(0, |(word, before)| before + word.count_ones());
        };
        let bits = word & ((1 << (end % u64::BITS)) - 1);
        self.before[index] + bits.count_ones()
    }

    /// Counts the clusters in use of a range. The first cluster has the number 0.
    #[must_use]
    pub fn used(&self, start: u32, count: u32) -> u32 {
        self.count(start.saturating_add(count)) - self.count(start)
    }
}

/// Clusters of a deleted file that follow each other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClusterRange {
    /// The first cluster, counted from 0.
    pub start: u32,
    /// The number of clusters.
    pub count: u32,
    /// The index of the file.
    pub file: usize,
}

/// What happened to the clusters of a deleted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterState {
    /// No other file has them, and no other deleted file had them.
    Free,
    /// Other files use some of them, or another deleted file had some of them. The volume
    /// does not tell which of the two files was the last one.
    PartlyReused,
    /// Other files use all of them.
    Reused,
}

/// Returns the state of the clusters of each of `files` files.
///
/// # Errors
///
/// Returns an error if there is no memory.
pub fn cluster_states(
    usage: &ClusterUsage,
    ranges: &mut [ClusterRange],
    files: usize,
) -> Result<Vec<ClusterState>, OutOfMemory> {
    /// The clusters of a file, the used ones, and whether another file had some.
    type Count = (u64, u64, bool);

    let mut counts = Vec::<Count>::new();
    counts.try_reserve_exact(files)?;
    counts.resize(files, (0, 0, false));
    sort_by_key(ranges, |range| range.start);
    // The range that ends last of all ranges before the current one.
    let mut last = None::<(u32, usize)>;
    for range in &*ranges {
        let count = &mut counts[range.file];
        count.0 += u64::from(range.count);
        count.1 += u64::from(usage.used(range.start, range.count));
        let end = range.start.saturating_add(range.count);
        if let Some((last_end, file)) = last
            && range.start < last_end
        {
            counts[range.file].2 = true;
            counts[file].2 = true;
        }
        if last.is_none_or(|(last_end, _)| last_end < end) {
            last = Some((end, range.file));
        }
    }
    let mut states = Vec::new();
    states.try_reserve_exact(files)?;
    states.extend(counts.iter().map(|(all, used, is_shared)| {
        if *used != 0 && used == all {
            ClusterState::Reused
        } else if *used != 0 || *is_shared {
            ClusterState::PartlyReused
        } else {
            ClusterState::Free
        }
    }));
    Ok(states)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn ranges_are_counted_over_words() {
        let usage = ClusterUsage::new(200, |cluster| Ok::<_, OutOfMemory>(cluster % 3 == 0));
        let usage = usage.expect("memory");
        for (start, count) in [(0, 200), (1, 2), (60, 10), (63, 1), (64, 64), (190, 50), (300, 5)] {
            let end = (start + count).min(200);
            let expected = (start..end).filter(|cluster| cluster % 3 == 0).count();
            assert_eq!(usage.used(start, count) as usize, expected, "{start} {count}");
        }
    }

    #[test]
    fn two_deleted_files_with_one_cluster_are_not_free() {
        let usage = ClusterUsage::new(100, |cluster| Ok::<_, OutOfMemory>(cluster >= 90));
        let usage = usage.expect("memory");
        let range = |start, count, file| ClusterRange { start, count, file };
        let mut ranges = [
            range(0, 10, 0),
            range(10, 5, 1),
            range(20, 30, 2),
            range(25, 2, 3),
            range(40, 15, 4),
            range(85, 10, 5),
            range(95, 5, 6),
        ];
        let states = cluster_states(&usage, &mut ranges, 8).expect("memory");
        let free: Vec<_> = (0..8).filter(|file| states[*file] == ClusterState::Free).collect();
        assert_eq!(free, [0, 1, 7]);
        assert_eq!(states[6], ClusterState::Reused);
    }
}
