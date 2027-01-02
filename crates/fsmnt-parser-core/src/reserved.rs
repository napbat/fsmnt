//! Space that waits for files that grow.
//!
//! Files that grow at the same time would take turns with the free clusters, and each
//! one would get many pieces. So a writer keeps the clusters after such a file free of
//! other files. This is only known in memory: the volume shows the clusters as free,
//! and a stop of the system loses nothing.

/// The most files that have reserved clusters.
const FILES: usize = 16;

#[derive(Clone, Copy, Debug)]
struct Range {
    owner: usize,
    start: u32,
    end: u32,
}

/// The clusters that each of a few files should get next. A file that grew long ago
/// loses them to another one.
#[derive(Debug, Default)]
pub struct ReservedClusters {
    ranges: [Option<Range>; FILES],
    /// The place for the next new range.
    next: usize,
}

impl ReservedClusters {
    /// Makes an empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ranges: [None; FILES],
            next: 0,
        }
    }

    /// Returns the end of the range with `cluster`, if it belongs to another owner.
    #[must_use]
    pub fn end_of_other(&self, owner: Option<usize>, cluster: u32) -> Option<u32> {
        let mut ranges = self.ranges.iter().flatten();
        let range = ranges.find(|range| (range.start..range.end).contains(&cluster))?;
        (Some(range.owner) != owner).then_some(range.end)
    }

    /// Gives `owner` the clusters from `start` to `end`, in the place of its old ones.
    pub fn reserve(&mut self, owner: usize, start: u32, end: u32) {
        let range = Some(Range { owner, start, end });
        let mut ranges = self.ranges.iter_mut();
        let own = ranges.find(|range| range.is_some_and(|range| range.owner == owner));
        if let Some(own) = own {
            *own = range;
        } else {
            self.ranges[self.next] = range;
            self.next = (self.next + 1) % FILES;
        }
    }

    /// Takes the clusters of `owner` back, and returns the start and the end.
    pub fn release(&mut self, owner: usize) -> Option<(u32, u32)> {
        let mut ranges = self.ranges.iter_mut();
        let own = ranges.find(|range| range.is_some_and(|range| range.owner == owner))?;
        own.take().map(|range| (range.start, range.end))
    }

    /// Takes all clusters back, because the volume is almost full.
    pub const fn clear(&mut self) {
        self.ranges = [None; FILES];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_another_owner_keeps_away() {
        let mut reserved = ReservedClusters::new();
        reserved.reserve(1, 10, 20);
        assert_eq!(reserved.end_of_other(Some(1), 10), None);
        assert_eq!(reserved.end_of_other(Some(2), 19), Some(20));
        assert_eq!(reserved.end_of_other(None, 20), None);
        reserved.reserve(1, 30, 40);
        assert_eq!(reserved.end_of_other(None, 10), None);
        assert_eq!(reserved.release(1), Some((30, 40)));
        assert_eq!(reserved.release(1), None);
    }

    #[test]
    fn the_oldest_range_makes_space() {
        let mut reserved = ReservedClusters::new();
        for owner in 0..17 {
            let start = u32::try_from(owner).expect("small") * 10;
            reserved.reserve(owner, start, start + 10);
        }
        assert_eq!(reserved.release(0), None);
        assert_eq!(reserved.release(16), Some((160, 170)));
    }
}
