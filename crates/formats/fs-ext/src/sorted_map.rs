//! A sorted map whose growth can fail.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::{OutOfMemory, try_push};

/// A map that keeps its entries in the order of the keys, in one vector.
///
/// A new key that is not the largest one moves the entries after it. So this map
/// is for the blocks and inodes of one change, and not for a list that an image
/// can make long in any order.
#[derive(Clone, Debug)]
pub(crate) struct SortedMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for SortedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SortedMap<K, V> {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = (&K, &V)> {
        self.0.iter().map(|(key, value)| (key, value))
    }

    pub(crate) fn as_slice(&self) -> &[(K, V)] {
        &self.0
    }

    pub(crate) fn keys(&self) -> impl ExactSizeIterator<Item = &K> {
        self.0.iter().map(|(key, _)| key)
    }

    pub(crate) fn values(&self) -> impl ExactSizeIterator<Item = &V> {
        self.0.iter().map(|(_, value)| value)
    }

    pub(crate) fn into_values(self) -> impl ExactSizeIterator<Item = V> {
        self.0.into_iter().map(|(_, value)| value)
    }
}

impl<K: Ord, V> SortedMap<K, V> {
    /// Makes a map from entries in the order of their keys.
    pub(crate) fn from_sorted(entries: Vec<(K, V)>) -> Self {
        debug_assert!(entries.is_sorted_by(|(a, _), (b, _)| a < b));
        Self(entries)
    }

    fn position(&self, key: &K) -> Result<usize, usize> {
        // The keys often come in their order.
        match self.0.last() {
            Some((last, _)) if last < key => Err(self.0.len()),
            _ => self.0.binary_search_by(|(other, _)| other.cmp(key)),
        }
    }

    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.position(key).is_ok()
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let index = self.position(key).ok()?;
        Some(&self.0[index].1)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let index = self.position(key).ok()?;
        Some(&mut self.0[index].1)
    }

    /// Sets the value of a key. Returns whether the key is new. After an error,
    /// the map is as before.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Result<bool, OutOfMemory> {
        match self.position(&key) {
            Ok(index) => {
                self.0[index].1 = value;
                Ok(false)
            }
            Err(index) => {
                self.0.try_reserve(1)?;
                self.0.insert(index, (key, value));
                Ok(true)
            }
        }
    }

    /// Returns the value of a key, and makes it with `make` if it is missing.
    pub(crate) fn get_or_insert_with(
        &mut self,
        key: K,
        make: impl FnOnce() -> V,
    ) -> Result<&mut V, OutOfMemory> {
        let index = match self.position(&key) {
            Ok(index) => index,
            Err(index) => {
                self.0.try_reserve(1)?;
                self.0.insert(index, (key, make()));
                index
            }
        };
        Ok(&mut self.0[index].1)
    }

    /// Makes space for `count` more keys.
    pub(crate) fn try_reserve(&mut self, count: usize) -> Result<(), OutOfMemory> {
        Ok(self.0.try_reserve(count)?)
    }

    /// The entries whose keys are in a range.
    pub(crate) fn range(&self, range: Range<K>) -> &[(K, V)] {
        let start = self.0.partition_point(|(key, _)| *key < range.start);
        let rest = &self.0[start..];
        &rest[..rest.partition_point(|(key, _)| *key < range.end)]
    }

    /// Removes the entries whose keys are in a range.
    pub(crate) fn remove_range(&mut self, range: Range<K>) {
        let start = self.0.partition_point(|(key, _)| *key < range.start);
        let count = self.range(range).len();
        self.0.drain(start..start + count);
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let index = self.position(key).ok()?;
        Some(self.0.remove(index).1)
    }
}

impl<K: Ord, V> SortedMap<K, Vec<V>> {
    /// Adds a value to the list of a key.
    pub(crate) fn push(&mut self, key: K, value: V) -> Result<(), OutOfMemory> {
        try_push(self.get_or_insert_with(key, Vec::new)?, value)
    }
}

impl<K: Ord, V> core::ops::Index<&K> for SortedMap<K, V> {
    type Output = V;

    fn index(&self, key: &K) -> &V {
        self.get(key).expect("the map has the key")
    }
}

impl<'m, K, V> IntoIterator for &'m SortedMap<K, V> {
    type Item = (&'m K, &'m V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'m, (K, V)>, fn(&'m (K, V)) -> (&'m K, &'m V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(key, value)| (key, value))
    }
}

impl<K, V> IntoIterator for SortedMap<K, V> {
    type Item = (K, V);
    type IntoIter = alloc::vec::IntoIter<(K, V)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// A set that keeps its keys in order, in one vector. See [`SortedMap`].
#[derive(Clone, Debug)]
pub(crate) struct SortedSet<K>(SortedMap<K, ()>);

impl<K> Default for SortedSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K> SortedSet<K> {
    pub(crate) const fn new() -> Self {
        Self(SortedMap::new())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &K> {
        self.0.keys()
    }
}

impl<K: Ord> SortedSet<K> {
    pub(crate) fn contains(&self, key: &K) -> bool {
        self.0.contains_key(key)
    }

    /// Adds a key. Returns whether it is new.
    pub(crate) fn insert(&mut self, key: K) -> Result<bool, OutOfMemory> {
        self.0.insert(key, ())
    }

    pub(crate) fn extend(&mut self, keys: impl IntoIterator<Item = K>) -> Result<(), OutOfMemory> {
        for key in keys {
            self.insert(key)?;
        }
        Ok(())
    }

    pub(crate) fn remove(&mut self, key: &K) -> bool {
        self.0.remove(key).is_some()
    }

    /// Keeps the keys for which `keep` is true.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.0.0.retain(|(key, ())| keep(key));
    }

    /// The keys in a range.
    pub(crate) fn range(&self, range: Range<K>) -> impl Iterator<Item = &K> {
        self.0.range(range).iter().map(|(key, ())| key)
    }
}

impl<'s, K> IntoIterator for &'s SortedSet<K> {
    type Item = &'s K;
    type IntoIter = core::iter::Map<core::slice::Iter<'s, (K, ())>, fn(&'s (K, ())) -> &'s K>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.0.iter().map(|(key, ())| key)
    }
}

impl<K> IntoIterator for SortedSet<K> {
    type Item = K;
    type IntoIter = core::iter::Map<alloc::vec::IntoIter<(K, ())>, fn((K, ())) -> K>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().map(|(key, ())| key)
    }
}

#[cfg(test)]
mod tests {
    use super::{SortedMap, SortedSet};

    #[test]
    fn the_entries_stay_in_order() {
        let mut map = SortedMap::new();
        for key in [5, 1, 9, 3, 7, 3] {
            map.insert(key, key * 2).unwrap();
        }
        assert_eq!(map.remove(&9), Some(18));
        assert_eq!(map.remove(&4), None);
        assert!(!map.insert(5, 0).unwrap());
        assert_eq!(
            map.clone().into_iter().collect::<Vec<_>>(),
            [(1, 2), (3, 6), (5, 0), (7, 14)]
        );

        let mut set = SortedSet::new();
        set.extend([7, 3, 1, 5, 3]).unwrap();
        assert_eq!(set.range(2..7).copied().collect::<Vec<_>>(), [3, 5]);
        assert_eq!(set.range(8..20).count(), 0);
    }
}
