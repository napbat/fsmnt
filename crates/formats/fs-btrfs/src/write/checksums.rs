//! The tree with the checksums of the data.
//!
//! An item has the checksums of sectors that are next to each other.

use alloc::vec::Vec;

use super::layout::ITEM;
use super::space::Extent;
use super::state::{Change, View};
use crate::item::{
    CHECKSUM_TREE_OBJECT_ID, EXTENT_CHECKSUM_KEY, EXTENT_CHECKSUM_OBJECT_ID, malformed,
};
use crate::{BtrfsError, DiskKey, Result};

/// The largest size of an item. A larger one costs too much for each change.
const LARGEST_ITEM: usize = 4096;

const fn key_at(logical: u64) -> DiskKey {
    DiskKey {
        object_id: EXTENT_CHECKSUM_OBJECT_ID,
        item_type: EXTENT_CHECKSUM_KEY,
        offset: logical,
    }
}

/// An item, without its bytes.
#[derive(Clone, Copy)]
struct Run {
    extent: Extent,
    size: usize,
}

impl View<'_> {
    /// The bytes of data that the checksums in `size` bytes are for.
    fn covered(self, size: usize) -> u64 {
        let geometry = self.io.geometry();
        size as u64 / geometry.checksum.size() as u64 * geometry.sector()
    }

    /// The size of the checksums for a part of the data.
    fn checksum_bytes(self, length: u64) -> Result<usize> {
        let geometry = self.io.geometry();
        usize::try_from(length / geometry.sector())
            .ok()
            .and_then(|count| count.checked_mul(geometry.checksum.size()))
            .ok_or(BtrfsError::IntegerOverflow)
    }

    fn run(self, key: DiskKey, size: usize) -> Result<Option<Run>> {
        if (key.object_id, key.item_type) != (EXTENT_CHECKSUM_OBJECT_ID, EXTENT_CHECKSUM_KEY) {
            return Ok(None);
        }
        let length = self.covered(size);
        if size == 0
            || !size.is_multiple_of(self.io.geometry().checksum.size())
            || key.offset.checked_add(length).is_none()
        {
            return Err(malformed(key));
        }
        let extent = Extent {
            logical: key.offset,
            length,
        };
        Ok(Some(Run { extent, size }))
    }

    /// Returns the last item that begins before `end`.
    #[inline(never)]
    fn last_run_before(self, end: u64) -> Result<Option<Run>> {
        let root = self.main_root(CHECKSUM_TREE_OBJECT_ID)?;
        let Some(last) = end.checked_sub(1) else {
            return Ok(None);
        };
        match self.last_to(root, key_at(last))? {
            Some(found) => self.run(found.key(), found.data().len()),
            None => Ok(None),
        }
    }

    /// Adds the checksums of an extent to `sums`.
    pub(super) fn read_checksums(self, extent: Extent, sums: &mut Vec<u8>) -> Result<()> {
        sums.try_reserve(self.checksum_bytes(extent.length)?)?;
        let root = self.main_root(CHECKSUM_TREE_OBJECT_ID)?;
        let mut logical = extent.logical;
        while logical < extent.end() {
            let found = self.last_to(root, key_at(logical))?;
            let missing = BtrfsError::DataChecksumMissing { logical };
            let Some(found) = found else {
                return Err(missing);
            };
            let run = self.run(found.key(), found.data().len())?;
            let Some(run) = run.filter(|run| logical < run.extent.end()) else {
                return Err(missing);
            };
            let end = extent.end().min(run.extent.end());
            let first = self.checksum_bytes(logical - run.extent.logical)?;
            let last = self.checksum_bytes(end - run.extent.logical)?;
            sums.extend_from_slice(&found.data()[first..last]);
            logical = end;
        }
        Ok(())
    }
}

impl Change<'_> {
    /// Adds the checksums of an extent that has none.
    #[inline(never)]
    pub(super) fn add_checksums(&mut self, logical: u64, mut sums: &[u8]) -> Result<()> {
        let one = self.geometry().checksum.size();
        let largest = LARGEST_ITEM.min(self.geometry().leaf_capacity() / 2 - ITEM) / one * one;
        let extent = Extent {
            logical,
            length: self.view().covered(sums.len()),
        };
        let mut last = self.view().last_run_before(extent.end())?;
        if last.is_some_and(|last| last.extent.end() > logical) {
            // A system that did not remove the checksums of a free extent left them.
            self.remove_checksums(extent)?;
            last = self.view().last_run_before(extent.end())?;
        }
        let mut logical = logical;
        // The checksums of a file that grows go to the item before them.
        if let Some(last) = last.filter(|last| last.extent.end() == logical && last.size < largest)
        {
            let (added, rest) = sums.split_at(sums.len().min(largest - last.size));
            self.resize(
                CHECKSUM_TREE_OBJECT_ID,
                key_at(last.extent.logical),
                last.size + added.len(),
                |bytes| bytes[last.size..].copy_from_slice(added),
            )?;
            logical += self.view().covered(added.len());
            sums = rest;
        }
        while !sums.is_empty() {
            let (added, rest) = sums.split_at(sums.len().min(largest));
            self.insert(
                CHECKSUM_TREE_OBJECT_ID,
                key_at(logical),
                added.len(),
                |bytes| bytes.copy_from_slice(added),
            )?;
            logical += self.view().covered(added.len());
            sums = rest;
        }
        Ok(())
    }

    /// Removes the checksums of an extent, if it has some.
    #[inline(never)]
    pub(super) fn remove_checksums(&mut self, extent: Extent) -> Result<()> {
        const TREE: u64 = CHECKSUM_TREE_OBJECT_ID;

        // From the end, so that each turn finds an item before the one of the last turn.
        while let Some(run) = self.view().last_run_before(extent.end())? {
            let old = run.extent;
            if old.end() <= extent.logical {
                break;
            }
            let key = key_at(old.logical);
            let before = self
                .view()
                .checksum_bytes(extent.logical.saturating_sub(old.logical))?;
            let after = self
                .view()
                .checksum_bytes(old.end().saturating_sub(extent.end()))?;
            if after > 0 {
                let bytes = self.item(TREE, key)?.ok_or_else(|| malformed(key))?;
                let rest = &bytes[run.size - after..];
                if before > 0 {
                    self.resize(TREE, key, before, |_| {})?;
                    self.insert(TREE, key_at(extent.end()), after, |new| {
                        new.copy_from_slice(rest);
                    })?;
                } else {
                    self.resize(TREE, key, after, |new| new.copy_from_slice(rest))?;
                    self.change_key(TREE, key, key_at(extent.end()))?;
                }
                // Another item can be before this one.
                continue;
            }
            if before > 0 {
                self.resize(TREE, key, before, |_| {})?;
                break;
            }
            self.remove(TREE, key)?;
        }
        Ok(())
    }
}
