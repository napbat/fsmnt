//! A map from records that arrive in any order.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_push};

/// Values with their keys. It can hold several values for one key, in the order
/// in which they came.
///
/// A `BTreeMap` stops the program when it has no memory. This collection returns
/// an error.
#[derive(Debug)]
pub(crate) struct SortedRecords<K, V> {
    /// The key, the number of the record, and the value.
    records: Vec<(K, usize, V)>,
}

impl<K: Copy + Ord, V> SortedRecords<K, V> {
    pub(crate) const fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    /// Adds a record. Call [`sort`](Self::sort) after the last one.
    pub(crate) fn push(&mut self, key: K, value: V) -> Result<(), OutOfMemory> {
        let number = self.records.len();
        try_push(&mut self.records, (key, number, value))
    }

    /// Prepares the collection for the other functions.
    pub(crate) fn sort(&mut self) {
        self.records
            .sort_unstable_by_key(|(key, number, _)| (*key, *number));
    }

    /// The values of `key`, in the order in which they came.
    pub(crate) fn all(&self, key: K) -> impl DoubleEndedIterator<Item = &V> {
        let start = self.records.partition_point(|(other, ..)| *other < key);
        self.records[start..]
            .iter()
            .take(self.records[start..].partition_point(|(other, ..)| *other == key))
            .map(|(.., value)| value)
    }

    /// The keys in order, each with its values.
    pub(crate) fn groups(&self) -> impl Iterator<Item = (K, impl Iterator<Item = &V>)> {
        self.records
            .chunk_by(|(left, ..), (right, ..)| left == right)
            .map(|group| (group[0].0, group.iter().map(|(.., value)| value)))
    }

    /// The records in the order of their keys.
    pub(crate) fn into_records(self) -> impl Iterator<Item = (K, V)> {
        self.records.into_iter().map(|(key, _, value)| (key, value))
    }
}
