//! A map whose growth can fail.

use alloc::vec::Vec;

use super::{OutOfMemory, try_push};

/// A map from unique keys to values, in one vector.
///
/// The number of comparisons for a key does not depend on the order in which
/// the keys come, so an image cannot make the map slow. A map of the standard
/// library stops the program when it has no memory. This one returns an error.
#[derive(Clone, Debug)]
pub struct TryMap<K, V> {
    /// Sorted runs, one for each bit of the length, with the largest run first.
    entries: Vec<(K, V)>,
}

impl<K, V> Default for TryMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> TryMap<K, V> {
    /// Makes an empty map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns the keys, in no special order.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(key, _)| key)
    }

    /// Returns whether the map has no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<K: Ord, V> TryMap<K, V> {
    fn index_of(&self, key: &K) -> Option<usize> {
        let mut start = 0;
        while let Some(bit) = (self.entries.len() - start).checked_ilog2() {
            let end = start + (1 << bit);
            let run = &self.entries[start..end];
            if let Ok(index) = run.binary_search_by(|(other, _)| other.cmp(key)) {
                return Some(start + index);
            }
            start = end;
        }
        None
    }

    /// Returns whether the map has `key`.
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.index_of(key).is_some()
    }

    /// Returns the value of `key`.
    #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> {
        self.index_of(key).map(|index| &self.entries[index].1)
    }

    /// Returns the value of `key`, to change it.
    #[must_use]
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.index_of(key).map(|index| &mut self.entries[index].1)
    }

    /// Sets the value of `key`, and returns whether the key is new.
    ///
    /// # Errors
    ///
    /// Returns an error if the map cannot grow. It is then as before.
    pub fn insert(&mut self, key: K, value: V) -> Result<bool, OutOfMemory> {
        if let Some(old) = self.get_mut(&key) {
            *old = value;
            return Ok(false);
        }
        try_push(&mut self.entries, (key, value))?;
        // The new run takes in each run of its size, as a carry does.
        let length = self.entries.len();
        let run = 1 << length.trailing_zeros();
        self.entries[length - run..].sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        Ok(true)
    }

    /// Returns the entries in the order of the keys.
    #[must_use]
    pub fn into_sorted(mut self) -> Vec<(K, V)> {
        self.entries
            .sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
        self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_map_finds_each_key_after_each_insert() {
        let mut map = TryMap::new();
        // 7 and 101 have no common factor, so each key comes one time.
        let keys = || (0..101_u32).map(|index| index * 7 % 101);
        for (count, key) in keys().enumerate() {
            assert_eq!(map.insert(key, key + 1), Ok(true));
            for (index, other) in keys().enumerate() {
                let expected = (index <= count).then_some(other + 1);
                assert_eq!(map.get(&other).copied(), expected);
            }
        }
        assert_eq!(map.insert(50, 0), Ok(false));
        assert_eq!(map.get(&50), Some(&0));
        assert!(map.into_sorted().is_sorted());
    }
}
