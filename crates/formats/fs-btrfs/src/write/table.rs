//! A hash table whose growth can fail.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::OutOfMemory;

/// The number of slots of the first allocation.
const FIRST_SLOTS: usize = 64;

/// A map from addresses on the volume to values.
///
/// After a removal, the next insertion of a key needs no memory. So a change can go
/// back without an error.
pub(super) struct Table<V> {
    /// A power of two, or empty.
    slots: Vec<Option<(u64, V)>>,
    count: usize,
}

impl<V> Table<V> {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            count: 0,
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.count
    }

    /// The first slot for a key.
    fn home(&self, key: u64) -> usize {
        // The high bits of the product depend on all bits of the key.
        let hash = key.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let bits = self.slots.len().trailing_zeros();
        // The result is smaller than the number of slots.
        usize::try_from(hash >> (64 - bits)).unwrap_or(0)
    }

    /// The slot that has `key`, or the free one for it.
    fn find(&self, key: u64) -> Result<usize, usize> {
        let mask = self.slots.len() - 1;
        let mut slot = self.home(key);
        loop {
            match &self.slots[slot] {
                Some((other, _)) if *other == key => return Ok(slot),
                Some(_) => slot = (slot + 1) & mask,
                None => return Err(slot),
            }
        }
    }

    pub(super) fn get(&self, key: u64) -> Option<&V> {
        if self.slots.is_empty() {
            return None;
        }
        let slot = self.find(key).ok()?;
        self.slots[slot].as_ref().map(|(_, value)| value)
    }

    pub(super) fn get_mut(&mut self, key: u64) -> Option<&mut V> {
        if self.slots.is_empty() {
            return None;
        }
        let slot = self.find(key).ok()?;
        self.slots[slot].as_mut().map(|(_, value)| value)
    }

    /// Makes space for one more key.
    pub(super) fn reserve(&mut self) -> Result<(), OutOfMemory> {
        // At most two of three slots have a key, so that a search is short.
        if (self.count + 1) * 3 <= self.slots.len() * 2 {
            return Ok(());
        }
        let size = (self.slots.len() * 2).max(FIRST_SLOTS);
        let mut slots = Vec::new();
        slots.try_reserve_exact(size)?;
        slots.resize_with(size, || None);
        let old = core::mem::replace(&mut self.slots, slots);
        for (key, value) in old.into_iter().flatten() {
            if let Err(slot) = self.find(key) {
                self.slots[slot] = Some((key, value));
            }
        }
        Ok(())
    }

    /// Sets the value of a key. A call of [`reserve`](Self::reserve) came before.
    pub(super) fn put(&mut self, key: u64, value: V) {
        match self.find(key) {
            Ok(slot) => self.slots[slot] = Some((key, value)),
            Err(slot) => {
                self.slots[slot] = Some((key, value));
                self.count += 1;
            }
        }
    }

    pub(super) fn remove(&mut self, key: u64) -> Option<V> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut hole = self.find(key).ok()?;
        let (_, value) = self.slots[hole].take()?;
        self.count -= 1;
        // A key after the hole moves into it if a search for the key passes the hole.
        let mut slot = (hole + 1) & mask;
        while let Some((other, _)) = &self.slots[slot] {
            let distance = slot.wrapping_sub(self.home(*other)) & mask;
            if distance >= (slot.wrapping_sub(hole) & mask) {
                self.slots.swap(hole, slot);
                hole = slot;
            }
            slot = (slot + 1) & mask;
        }
        Some(value)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &V)> {
        self.slots
            .iter()
            .flatten()
            .map(|(key, value)| (*key, value))
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (u64, &mut V)> {
        self.slots
            .iter_mut()
            .flatten()
            .map(|(key, value)| (*key, value))
    }

    /// Removes all keys, and keeps the memory if it is small.
    pub(super) fn clear(&mut self) {
        if self.slots.len() > 1 << 14 {
            self.slots = Vec::new();
        } else {
            self.slots.iter_mut().for_each(|slot| *slot = None);
        }
        self.count = 0;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use fsmnt_testkit::Random;

    use super::*;

    #[test]
    fn the_table_has_the_keys_of_the_model() {
        let mut random = Random::new(1);
        let mut table = Table::new();
        let mut model = HashMap::new();
        for round in 0..20_000_u64 {
            let key = random.below(900) as u64 * 4096;
            if random.below(3) == 0 {
                assert_eq!(table.remove(key), model.remove(&key));
            } else {
                table.reserve().expect("memory");
                table.put(key, round);
                model.insert(key, round);
            }
            let key = random.below(900) as u64 * 4096;
            assert_eq!(table.get(key), model.get(&key));
            assert_eq!(table.get_mut(key), model.get_mut(&key));
        }
        assert_eq!(table.len(), model.len());
        assert_eq!(
            table
                .iter()
                .map(|(key, &value)| (key, value))
                .collect::<HashMap<_, _>>(),
            model
        );
        table.clear();
        assert!(table.get(4096).is_none() && table.iter_mut().next().is_none());
    }
}
