//! Blocks that are in memory, and not yet on the source.

use alloc::vec::Vec;

use crate::Result;

/// The content of blocks, in the order of their numbers.
#[derive(Default)]
pub(super) struct BlockMap(Vec<(u32, Vec<u8>)>);

impl BlockMap {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) const fn len(&self) -> usize {
        self.0.len()
    }

    fn position(&self, number: u32) -> Result<usize, usize> {
        self.0.binary_search_by_key(&number, |(other, _)| *other)
    }

    pub(super) fn contains(&self, number: u32) -> bool {
        self.position(number).is_ok()
    }

    pub(super) fn get(&self, number: u32) -> Option<&[u8]> {
        let index = self.position(number).ok()?;
        self.0.get(index).map(|(_, bytes)| bytes.as_slice())
    }

    pub(super) fn get_mut(&mut self, number: u32) -> Option<&mut [u8]> {
        let index = self.position(number).ok()?;
        self.0.get_mut(index).map(|(_, bytes)| bytes.as_mut_slice())
    }

    /// Makes room for `count` more blocks, so that [`put`](Self::put) cannot fail.
    pub(super) fn reserve(&mut self, count: usize) -> Result<()> {
        Ok(self.0.try_reserve(count)?)
    }

    /// Stores a block after a call of [`reserve`](Self::reserve).
    pub(super) fn put(&mut self, number: u32, bytes: Vec<u8>) {
        match self.position(number) {
            Ok(index) => self.0[index].1 = bytes,
            Err(index) => self.0.insert(index, (number, bytes)),
        }
    }

    pub(super) fn insert(&mut self, number: u32, bytes: Vec<u8>) -> Result<()> {
        self.reserve(1)?;
        self.put(number, bytes);
        Ok(())
    }

    /// Moves all blocks of `other`, for which there is room.
    pub(super) fn append(&mut self, other: &mut Self) {
        for (number, bytes) in other.0.drain(..) {
            self.put(number, bytes);
        }
    }

    pub(super) fn retain(&mut self, keep: impl Fn(u32) -> bool) {
        self.0.retain(|(number, _)| keep(*number));
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.0
            .iter()
            .map(|(number, bytes)| (*number, bytes.as_slice()))
    }
}
