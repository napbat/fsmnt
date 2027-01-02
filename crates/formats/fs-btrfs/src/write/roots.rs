//! The roots of the trees: their items in the root tree.

use fsmnt_parser_core::memory::try_push;
use zerocopy::{FromBytes, LittleEndian as LE, U64};

use super::layout;
use super::state::{Change, Missing, Root, Undo, View};
use super::tree::Found;
use crate::item::raw::{ROOT_ITEM_LEGACY_SIZE, RawRootItem, RawRootItemLegacy};
use crate::item::{
    CHUNK_TREE_OBJECT_ID, FIRST_FREE_OBJECT_ID, LAST_FREE_OBJECT_ID, ROOT_FLAG_READ_ONLY,
    ROOT_ITEM_KEY, ROOT_TREE_OBJECT_ID, RootItem,
};
use crate::{BtrfsError, DiskKey, Result};

impl<'a> View<'a> {
    /// Returns the root of a tree that memory has.
    fn known_root(self, tree: u64) -> Option<usize> {
        self.state.roots.iter().position(|root| root.id == tree)
    }

    /// Returns the root of a tree that each operation needs, so memory has it.
    pub(super) fn main_root(self, tree: u64) -> Result<&'a Root> {
        self.known_root(tree)
            .map(|index| &self.state.roots[index])
            .ok_or(BtrfsError::TreeRootNotFound { tree_id: tree })
    }

    /// Returns the root of a tree.
    pub(super) fn root(self, tree: u64) -> Result<Root> {
        match self.known_root(tree) {
            Some(index) => Ok(self.state.roots[index]),
            None => self
                .read_root(tree)?
                .ok_or(BtrfsError::TreeRootNotFound { tree_id: tree }),
        }
    }

    /// Returns the newest root item of a tree.
    pub(super) fn root_item(self, tree: u64) -> Result<Option<Found<'a>>> {
        let root_tree = self.main_root(ROOT_TREE_OBJECT_ID)?;
        let last = DiskKey::range_end(tree, ROOT_ITEM_KEY);
        let found = self.last_to(root_tree, last)?;
        Ok(found.filter(|found| {
            (found.key().object_id, found.key().item_type) == (tree, ROOT_ITEM_KEY)
        }))
    }

    #[inline(never)]
    pub(super) fn read_root(self, tree: u64) -> Result<Option<Root>> {
        let Some(found) = self.root_item(tree)? else {
            return Ok(None);
        };
        let key = found.key();
        let sector_size = u32::try_from(self.io.geometry().sector_size)
            .map_err(|_| BtrfsError::IntegerOverflow)?;
        let item = RootItem::parse(key, found.data(), sector_size, self.state.generation)?;
        let raw = RawRootItemLegacy::ref_from_bytes(&found.data()[..ROOT_ITEM_LEGACY_SIZE])
            .map_err(|_| crate::item::malformed(key))?;
        Ok(Some(Root {
            id: tree,
            key_offset: item.key_offset,
            logical: item.logical,
            generation: item.generation,
            level: item.level,
            used: raw.bytes_used.get(),
            last_snapshot: raw.last_snapshot.get(),
            is_read_only: item.flags & ROOT_FLAG_READ_ONLY != 0,
            next_inode: None,
            is_changed: false,
            changed: None,
        }))
    }
}

impl Change<'_> {
    /// Returns the index of a root in memory.
    pub(super) fn root_index(&mut self, tree: u64) -> Result<usize> {
        self.view().known_root(tree).ok_or_else(|| {
            // `Metadata::change` reads the root, and starts the operation again.
            self.state.missing = Some(Missing::Root(tree));
            BtrfsError::TreeRootNotFound { tree_id: tree }
        })
    }

    pub(super) fn add_root(&mut self, root: Root) -> Result<usize> {
        try_push(&mut self.state.roots, root)?;
        if let Err(error) = self.note(Undo::NewRoot) {
            self.state.roots.pop();
            return Err(error);
        }
        Ok(self.state.roots.len() - 1)
    }

    /// Returns the number for a new inode of a subvolume.
    pub(super) fn new_inode_number(&mut self, tree: u64) -> Result<u64> {
        let index = self.root_index(tree)?;
        let root = self.state.roots[index];
        let number = if let Some(number) = root.next_inode {
            number
        } else {
            let last = DiskKey::range_end(LAST_FREE_OBJECT_ID, u8::MAX);
            let found = self.view().last_to(&root, last)?;
            found
                .map_or(0, |found| found.key().object_id)
                .checked_add(1)
                .unwrap_or(u64::MAX)
                .max(FIRST_FREE_OBJECT_ID + 1)
        };
        if number >= LAST_FREE_OBJECT_ID {
            return Err(BtrfsError::DiskFull);
        }
        self.change_root(index, |root| root.next_inode = Some(number + 1))?;
        Ok(number)
    }

    /// Writes the new roots to the root tree. Returns whether there was one.
    #[inline(never)]
    pub(super) fn write_roots(&mut self) -> Result<bool> {
        let mut found = false;
        for index in 0..self.state.roots.len() {
            let root = self.state.roots[index];
            // The superblock has the roots of these trees.
            if matches!(root.id, ROOT_TREE_OBJECT_ID | CHUNK_TREE_OBJECT_ID) || !root.is_changed {
                continue;
            }
            self.write_root(index, &root)?;
            found = true;
        }
        Ok(found)
    }

    #[inline(never)]
    fn write_root(&mut self, index: usize, root: &Root) -> Result<()> {
        let generation = self.state.generation;
        let key = DiskKey {
            object_id: root.id,
            item_type: ROOT_ITEM_KEY,
            offset: root.key_offset,
        };
        self.edit(ROOT_TREE_OBJECT_ID, key, |bytes| {
            if let Ok((raw, _)) = RawRootItemLegacy::mut_from_prefix(bytes) {
                raw.generation = U64::new(generation);
                raw.logical = U64::new(root.logical);
                raw.level = root.level;
                raw.bytes_used = U64::new(root.used);
                raw.last_snapshot = U64::new(root.last_snapshot);
            }
            if let Ok((raw, _)) = RawRootItem::mut_from_prefix(bytes) {
                raw.extension.generation = U64::<LE>::new(generation);
                if let Some(time) = root.changed {
                    raw.extension.changed_transaction_id = U64::new(generation);
                    raw.extension.changed = time.to_raw();
                }
            }
        })?;
        self.change_root(index, |root| root.is_changed = false)
    }

    /// Notes the time of a change in a subvolume.
    pub(super) fn touch_root(&mut self, tree: u64) -> Result<()> {
        let (index, time) = (self.root_index(tree)?, self.time);
        if self.state.roots[index].changed == Some(time) {
            return Ok(());
        }
        self.change_root(index, |root| root.changed = Some(time))
    }
}

/// The root in a block of a tree.
pub(super) fn root_of(tree: u64, block: &[u8]) -> Root {
    Root {
        id: tree,
        key_offset: 0,
        logical: layout::logical(block),
        generation: layout::generation(block),
        level: layout::level(block),
        used: 0,
        last_snapshot: 0,
        is_read_only: false,
        next_inode: None,
        is_changed: false,
        changed: None,
    }
}
