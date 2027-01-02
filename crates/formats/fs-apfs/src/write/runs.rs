//! Sets of blocks as runs.

use alloc::vec::Vec;

use crate::error::Result;

/// Blocks in a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Run {
    pub(super) start: u64,
    pub(super) length: u64,
}

impl Run {
    pub(super) const fn end(self) -> u64 {
        self.start + self.length
    }

    /// The blocks that are in both.
    pub(super) fn common(self, other: Self) -> Option<Self> {
        let start = self.start.max(other.start);
        let end = self.end().min(other.end());
        (start < end).then(|| Self {
            start,
            length: end - start,
        })
    }
}

/// Runs without a common block, in the order of their places.
#[derive(Debug, Default)]
pub(super) struct RunSet(Vec<Run>);

impl RunSet {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Makes room for `count` more calls of [`put`](Self::put) and
    /// [`cut`](Self::cut), which then cannot fail.
    pub(super) fn reserve(&mut self, count: usize) -> Result<()> {
        Ok(self.0.try_reserve(count)?)
    }

    pub(super) fn runs(&self) -> &[Run] {
        &self.0
    }

    pub(super) fn take(&mut self) -> Vec<Run> {
        core::mem::take(&mut self.0)
    }

    fn first_after(&self, block: u64) -> usize {
        self.0.partition_point(|run| run.end() <= block)
    }

    /// Adds blocks that are not in the set.
    pub(super) fn put(&mut self, run: Run) {
        let index = self.first_after(run.start);
        if index > 0 && self.0[index - 1].end() == run.start {
            self.0[index - 1].length += run.length;
        } else {
            self.0.insert(index, run);
        }
    }

    /// The parts of `run` that are in the set.
    pub(super) fn parts(&self, run: Run) -> impl Iterator<Item = Run> {
        self.0[self.first_after(run.start)..]
            .iter()
            .map_while(move |own| own.common(run))
    }

    pub(super) fn has_part(&self, run: Run) -> bool {
        self.parts(run).next().is_some()
    }

    /// Removes the blocks of `run`.
    pub(super) fn cut(&mut self, run: Run) {
        let mut index = self.first_after(run.start);
        while let Some(&own) = self.0.get(index)
            && own.common(run).is_some()
        {
            let left = Run {
                start: own.start,
                length: run.start.saturating_sub(own.start),
            };
            let right = Run {
                start: run.end(),
                length: own.end().saturating_sub(run.end()),
            };
            match (left.length > 0, right.length > 0) {
                (false, false) => {
                    self.0.remove(index);
                }
                (true, false) => {
                    self.0[index] = left;
                    index += 1;
                }
                (false, true) => self.0[index] = right,
                (true, true) => {
                    self.0[index] = left;
                    self.0.insert(index + 1, right);
                }
            }
            if right.length > 0 {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn run(start: u64, length: u64) -> Run {
        Run { start, length }
    }

    #[test]
    fn a_set_matches_a_list_of_blocks() {
        let mut random = fsmnt_testkit::Random::new(5);
        let mut set = RunSet::new();
        let mut blocks = [false; 200];
        for _ in 0..3000 {
            let start = random.below(190);
            let wanted = run(start as u64, 1 + random.below(10) as u64);
            let range = start..start + usize::try_from(wanted.length).expect("a small run");
            set.reserve(1).expect("memory");
            if random.below(2) == 0 {
                set.cut(wanted);
                blocks[range].fill(false);
            } else if !blocks[range.clone()].contains(&true) {
                assert!(!set.has_part(wanted));
                set.put(wanted);
                blocks[range].fill(true);
            }
            let found = set.runs().iter().flat_map(|run| run.start..run.end());
            let expected =
                (0..200).filter(|&block| usize::try_from(block).is_ok_and(|block| blocks[block]));
            assert!(found.eq(expected));
        }
    }
}
