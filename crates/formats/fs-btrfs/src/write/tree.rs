//! Searches in the trees, and changes of their items.
//!
//! The last commit must stay complete until the next one, so a change copies each
//! block on its way from the root to the leaf. The copies belong to the running
//! transaction, and later changes of it use them without another copy.

use alloc::vec::Vec;

use super::layout::{self, Header, ITEM};
use super::refs::{Target, User};
use super::space::Extent;
use super::state::{BlockRef, Change, Root, View};
use crate::chunk::content;
use crate::item::{CHUNK_TREE_OBJECT_ID, EXTENT_DATA_KEY};
use crate::tree::BlockPointer;
use crate::{BtrfsError, DiskKey, Result};

/// The number of levels that a tree can have.
const LEVELS: usize = 8;

/// An item that a search found.
pub(super) struct Found<'a> {
    block: BlockRef<'a>,
    slot: usize,
    /// The first key of the next leaf.
    next: Option<DiskKey>,
}

impl Found<'_> {
    pub(super) fn key(&self) -> DiskKey {
        layout::key(&self.block, self.slot)
    }

    pub(super) fn data(&self) -> &[u8] {
        layout::item(&self.block, self.slot)
    }
}

impl<'a> View<'a> {
    pub(super) fn child(block: &[u8], slot: usize) -> BlockPointer {
        let (logical, generation) = layout::pointer(block, slot);
        BlockPointer {
            logical,
            level: layout::level(block).saturating_sub(1),
            generation: Some(generation),
            first_key: Some(layout::key(block, slot)),
        }
    }

    /// Finds the leaf that can have a key, and the slot of the key in it.
    fn search(self, root: &Root, key: DiskKey) -> Result<(Found<'a>, bool)> {
        let mut block = self.block(&root.pointer(), root.id)?;
        let mut next = None;
        // The level decreases with each step.
        while layout::level(&block) > 0 {
            let slot = layout::child_slot(&block, key);
            if slot + 1 < layout::count(&block) {
                next = Some(layout::key(&block, slot + 1));
            }
            let child = Self::child(&block, slot);
            block = self.block(&child, root.id)?;
        }
        let (slot, is_found) = match layout::find(&block, key) {
            Ok(slot) => (slot, true),
            Err(slot) => (slot, false),
        };
        Ok((Found { block, slot, next }, is_found))
    }

    /// Returns the item with a key.
    pub(super) fn get(self, root: &Root, key: DiskKey) -> Result<Option<Found<'a>>> {
        let (found, is_found) = self.search(root, key)?;
        Ok(is_found.then_some(found))
    }

    /// Returns the last item whose key is not after `key`.
    pub(super) fn last_to(self, root: &Root, key: DiskKey) -> Result<Option<Found<'a>>> {
        let (mut found, is_found) = self.search(root, key)?;
        if !is_found {
            // The first key of each leaf is in its parent. So only the first leaf of
            // the tree can begin after the key.
            let Some(slot) = found.slot.checked_sub(1) else {
                return Ok(None);
            };
            found.slot = slot;
        }
        Ok(Some(found))
    }

    /// Returns the first item whose key is not before `key`.
    pub(super) fn first_from(self, root: &Root, key: DiskKey) -> Result<Option<Found<'a>>> {
        let (found, _) = self.search(root, key)?;
        self.settle(root, found)
    }

    /// Returns the item after another one.
    pub(super) fn after(self, root: &Root, mut found: Found<'a>) -> Result<Option<Found<'a>>> {
        found.slot += 1;
        self.settle(root, found)
    }

    /// Goes to the next leaf at the end of a leaf.
    fn settle(self, root: &Root, found: Found<'a>) -> Result<Option<Found<'a>>> {
        if found.slot < layout::count(&found.block) {
            return Ok(Some(found));
        }
        let Some(next) = found.next else {
            return Ok(None);
        };
        drop(found.block);
        // The parent has the first key of the leaf, so this finds it.
        let (found, is_found) = self.search(root, next)?;
        Ok(is_found.then_some(found))
    }
}

/// The blocks from the root to a leaf, and the slot in each one. All are dirty.
struct Path {
    /// The level is the index.
    steps: [(u64, usize); LEVELS],
    levels: usize,
    is_found: bool,
}

impl Path {
    const fn new() -> Self {
        Self {
            steps: [(0, 0); LEVELS],
            levels: 0,
            is_found: false,
        }
    }

    const fn leaf(&self) -> (u64, usize) {
        self.steps[0]
    }
}

/// What a change does in the leaf.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// It can need a new leaf, so each node on the way gets space for a pointer.
    Grow,
    Keep,
}

impl Change<'_> {
    /// Copies a block for the running transaction, if it is not a copy already.
    /// Returns its address.
    fn cow(&mut self, root: &Root, pointer: &BlockPointer) -> Result<u64> {
        // A snapshot of this transaction can share a block of this transaction.
        let shares =
            |generation: u64| root.can_have_snapshots() && generation <= root.last_snapshot;
        if self.is_dirty(pointer.logical)
            && !shares(pointer.generation.unwrap_or(self.state.generation))
        {
            return Ok(pointer.logical);
        }
        self.copy(root, pointer, shares(pointer.generation.unwrap_or(0)))
    }

    /// Makes the copy of a block, and moves the references of its children to it.
    #[inline(never)]
    fn copy(&mut self, root: &Root, pointer: &BlockPointer, may_be_shared: bool) -> Result<u64> {
        let mut data = self.buffer()?;
        data.copy_from_slice(&self.view().block(pointer, root.id)?);
        let old = self.node_target(pointer.logical, pointer.level);
        let (count, is_full) = if may_be_shared {
            self.extent_references(old)?
        } else {
            (1, false)
        };
        let full = User::SharedTree {
            parent: pointer.logical,
        };
        let (own, other) = (root.id, layout::owner(&data));
        if count > 1 {
            if other == own && !is_full {
                // The copy takes the references with the name of this tree. So the other
                // trees need references with the name of the old block.
                self.count_children(&data, other, full, true)?;
                self.set_full_references(old)?;
            } else {
                self.count_children(&data, own, User::Tree { root: own }, true)?;
            }
        } else if is_full {
            self.count_children(&data, own, User::Tree { root: own }, true)?;
            self.count_children(&data, other, full, false)?;
        }
        let logical = self.allocate_node(root.id, pointer.level)?;
        let generation = self.state.generation;
        layout::set_header(
            &mut data,
            Header {
                logical,
                generation,
                owner: root.id,
            },
        );
        self.add_block(logical, data)?;
        self.drop_node(root.id, old, count <= 1)?;
        Ok(logical)
    }

    /// The extent of a tree block.
    fn node_target(&self, logical: u64, level: u8) -> Target {
        Target {
            logical,
            length: self.geometry().node(),
            level: Some(level),
        }
    }

    /// Adds or removes one user for each child of a block. `user` is the block with a
    /// name for the children, and `root` is the tree that the files in it belong to.
    #[inline(never)]
    fn count_children(&mut self, data: &[u8], root: u64, user: User, adds: bool) -> Result<()> {
        let level = layout::level(data);
        for slot in 0..layout::count(data) {
            let (target, user) = if level > 0 {
                let (logical, _) = layout::pointer(data, slot);
                (self.node_target(logical, level - 1), user)
            } else {
                let key = layout::key(data, slot);
                let Some((target, offset)) = data_extent(key, layout::item(data, slot))? else {
                    continue;
                };
                let inode = key.object_id;
                let user = match user {
                    User::SharedTree { parent } => User::SharedData { parent },
                    _ => User::Data {
                        root,
                        inode,
                        offset,
                    },
                };
                (target, user)
            };
            if adds {
                self.add_user(target, user)?;
            } else {
                self.drop_user(target, user)?;
            }
        }
        Ok(())
    }

    /// Takes space for a tree block, with a reference of its tree.
    #[inline(never)]
    fn allocate_node(&mut self, tree: u64, level: u8) -> Result<u64> {
        let kind = if tree == CHUNK_TREE_OBJECT_ID {
            content::SYSTEM
        } else {
            content::METADATA
        };
        let size = self.geometry().node();
        let Extent { logical, .. } = self.allocate(kind, size, size, None)?;
        let target = self.node_target(logical, level);
        self.add_extent(target)?;
        self.add_user(target, User::Tree { root: tree })?;
        Ok(logical)
    }

    /// Removes the reference of a tree to one of its blocks. `is_last` tells that no
    /// other tree has the block.
    #[inline(never)]
    fn drop_node(&mut self, tree: u64, target: Target, is_last: bool) -> Result<()> {
        let is_unused = self.drop_user(target, User::Tree { root: tree })?;
        if is_last && self.is_dirty(target.logical) {
            self.remove_block(target.logical)?;
            if is_unused {
                // No tree on the disk knows the block.
                self.forget_extent(target.logical)?;
                self.give(Extent {
                    logical: target.logical,
                    length: target.length,
                })?;
            }
        }
        Ok(())
    }

    /// Makes an empty block.
    #[inline(never)]
    fn new_node(&mut self, root: &Root, level: u8) -> Result<u64> {
        let logical = self.allocate_node(root.id, level)?;
        let mut data = self.buffer()?;
        data.fill(0);
        let geometry = self.geometry();
        layout::format(&mut data, &geometry.fsid, &geometry.chunk_tree_uuid, level);
        layout::set_header(
            &mut data,
            Header {
                logical,
                generation: self.state.generation,
                owner: root.id,
            },
        );
        self.add_block(logical, data)?;
        let index = self.root_index(root.id)?;
        self.change_root(index, |root| {
            root.used += geometry.node();
        })?;
        Ok(logical)
    }

    /// Removes a block that no pointer leads to any more.
    #[inline(never)]
    fn free_node(&mut self, tree: u64, logical: u64, level: u8) -> Result<()> {
        let target = self.node_target(logical, level);
        self.drop_node(tree, target, true)?;
        let index = self.root_index(tree)?;
        self.change_root(index, |root| {
            root.used = root.used.saturating_sub(target.length);
        })
    }

    /// Makes a tree with one empty leaf. Returns the address of the leaf.
    pub(super) fn add_empty_tree(&mut self, tree: u64) -> Result<u64> {
        let root = Root {
            id: tree,
            key_offset: 0,
            logical: 0,
            generation: self.state.generation,
            level: 0,
            used: 0,
            last_snapshot: 0,
            is_read_only: false,
            next_inode: None,
            is_changed: false,
            changed: None,
        };
        self.add_root(root)?;
        let logical = self.new_node(&root, 0)?;
        self.set_root(tree, logical, 0)?;
        Ok(logical)
    }

    /// Makes sure that the root block of a tree belongs to this transaction.
    pub(super) fn renew_root(&mut self, tree: u64) -> Result<Root> {
        let first = DiskKey::range_start(0, 0);
        self.descend(&mut Path::new(), tree, first, Purpose::Keep)?;
        let index = self.root_index(tree)?;
        Ok(self.state.roots[index])
    }

    /// Copies the root block of a tree for another tree, which shares its children.
    /// Returns the address of the copy.
    pub(super) fn share_root(&mut self, root: &Root, tree: u64) -> Result<u64> {
        let mut data = self.buffer()?;
        data.copy_from_slice(self.dirty(root.logical)?);
        self.count_children(&data, tree, User::Tree { root: tree }, true)?;
        let logical = self.allocate_node(tree, root.level)?;
        layout::set_header(
            &mut data,
            Header {
                logical,
                generation: self.state.generation,
                owner: tree,
            },
        );
        self.add_block(logical, data)?;
        Ok(logical)
    }

    fn set_root(&mut self, tree: u64, logical: u64, level: u8) -> Result<()> {
        let index = self.root_index(tree)?;
        let generation = self.state.generation;
        self.change_root(index, |root| {
            root.logical = logical;
            root.level = level;
            root.generation = generation;
            root.is_changed = true;
        })
    }

    /// Goes from the root to the leaf for a key, and copies each block.
    #[inline(never)]
    fn descend(
        &mut self,
        path: &mut Path,
        tree: u64,
        key: DiskKey,
        purpose: Purpose,
    ) -> Result<()> {
        let index = self.root_index(tree)?;
        let root = self.state.roots[index];
        let logical = self.cow(&root, &root.pointer())?;
        if logical != root.logical {
            self.set_root(tree, logical, root.level)?;
        }
        path.levels = usize::from(root.level) + 1;
        if path.levels > LEVELS {
            return Err(BtrfsError::MalformedTreeBlock { logical });
        }
        let mut level = usize::from(root.level);
        path.steps[level] = (logical, 0);
        while level > 0 {
            if purpose == Purpose::Grow && self.is_full(path.steps[level].0)? {
                self.split_node(&root, path, level, key)?;
            }
            let (logical, _) = path.steps[level];
            let block = self.dirty(logical)?;
            let slot = layout::child_slot(block, key);
            let child = View::child(block, slot);
            let copy = self.cow(&root, &child)?;
            if copy != child.logical {
                let generation = self.state.generation;
                layout::set_pointer(self.modify(logical)?, slot, copy, generation);
            }
            path.steps[level].1 = slot;
            level -= 1;
            path.steps[level] = (copy, 0);
        }
        let found = layout::find(self.dirty(path.steps[0].0)?, key);
        path.is_found = found.is_ok();
        path.steps[0].1 = found.unwrap_or_else(|slot| slot);
        Ok(())
    }

    /// The bytes of a dirty block.
    fn dirty(&self, logical: u64) -> Result<&[u8]> {
        match self.state.blocks.get(logical) {
            Some(super::state::Entry::Dirty(dirty)) => Ok(&dirty.data),
            _ => Err(BtrfsError::MalformedTreeBlock { logical }),
        }
    }

    fn is_full(&self, logical: u64) -> Result<bool> {
        let block = self.dirty(logical)?;
        // `make_room` can add several leaves.
        Ok(layout::count(block) + 3 > layout::max_pointers(block))
    }

    /// Makes a root above the present one.
    #[inline(never)]
    fn raise_root(&mut self, root: &Root, path: &mut Path) -> Result<()> {
        if path.levels == LEVELS {
            return Err(BtrfsError::DiskFull);
        }
        let (old, _) = path.steps[path.levels - 1];
        let level = u8::try_from(path.levels).map_err(|_| BtrfsError::IntegerOverflow)?;
        let first = layout::key(self.dirty(old)?, 0);
        let new = self.new_node(root, level)?;
        let generation = self.state.generation;
        layout::insert_pointer(self.modify(new)?, 0, first, old, generation);
        self.set_root(root.id, new, level)?;
        path.steps[path.levels] = (new, 0);
        path.levels += 1;
        Ok(())
    }

    /// Moves the records from `slot` of a block to a new one after it. The parent has
    /// space for a pointer.
    fn split_block(
        &mut self,
        root: &Root,
        path: &mut Path,
        level: usize,
        slot: usize,
    ) -> Result<u64> {
        if level + 1 == path.levels {
            self.raise_root(root, path)?;
        }
        let (logical, _) = path.steps[level];
        let level_number = u8::try_from(level).map_err(|_| BtrfsError::IntegerOverflow)?;
        let right = self.new_node(root, level_number)?;
        let mut data = self.take_content(right)?;
        let result = self
            .modify(logical)
            .map(|left| layout::split(left, &mut data, slot));
        self.put_back(right, data);
        result?;
        Ok(right)
    }

    /// Adds the pointer to a block that a split made.
    #[inline(never)]
    fn link_split(&mut self, path: &Path, level: usize, right: u64, key: DiskKey) -> Result<()> {
        let (parent, slot) = path.steps[level + 1];
        let generation = self.state.generation;
        layout::insert_pointer(self.modify(parent)?, slot + 1, key, right, generation);
        Ok(())
    }

    /// Divides a full node, and goes on in the part for `key`.
    #[inline(never)]
    fn split_node(
        &mut self,
        root: &Root,
        path: &mut Path,
        level: usize,
        key: DiskKey,
    ) -> Result<()> {
        let (logical, _) = path.steps[level];
        let middle = layout::count(self.dirty(logical)?) / 2;
        let first = layout::key(self.dirty(logical)?, middle);
        let right = self.split_block(root, path, level, middle)?;
        self.link_split(path, level, right, first)?;
        if key >= first {
            path.steps[level].0 = right;
            path.steps[level + 1].1 += 1;
        }
        Ok(())
    }

    /// Makes `needed` free bytes in the leaf, for a new item at the slot of the path,
    /// or for the item that is there.
    #[inline(never)]
    fn make_room(&mut self, tree: u64, path: &mut Path, key: DiskKey, needed: usize) -> Result<()> {
        // After two turns, the item is alone in its leaf.
        for _ in 0..3 {
            let index = self.root_index(tree)?;
            let root = self.state.roots[index];
            let (logical, slot) = path.leaf();
            let block = self.dirty(logical)?;
            if layout::free_space(block) >= needed {
                return Ok(());
            }
            let count = layout::count(block);
            let middle = split_slot(block, slot, needed, path.is_found);
            if path.is_found && !(1..count).contains(&middle) {
                break;
            }
            // An empty new leaf is for the new item.
            let first = if middle < count {
                layout::key(block, middle)
            } else {
                key
            };
            let goes_right = slot > middle || slot == middle && (path.is_found || middle == count);
            let right = self.split_block(&root, path, 0, middle)?;
            self.link_split(path, 0, right, first)?;
            if goes_right {
                path.steps[0] = (right, slot - middle);
                path.steps[1].1 += 1;
            }
        }
        let (logical, _) = path.leaf();
        if layout::free_space(self.dirty(logical)?) >= needed {
            return Ok(());
        }
        Err(BtrfsError::ItemTooLarge)
    }

    /// Writes the first key of a changed block into the nodes above it.
    #[inline(never)]
    fn fix_keys(&mut self, path: &Path, mut level: usize, key: DiskKey) -> Result<()> {
        while path.steps[level].1 == 0 && level + 1 < path.levels {
            level += 1;
            let (logical, slot) = path.steps[level];
            if layout::key(self.dirty(logical)?, slot) != key {
                layout::set_key(self.modify(logical)?, slot, key);
            }
        }
        Ok(())
    }

    /// Adds an item with `size` bytes. `fill` gets zeros.
    pub(super) fn insert(
        &mut self,
        tree: u64,
        key: DiskKey,
        size: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<()> {
        let path = self.insert_zeros(tree, key, size)?;
        let (logical, slot) = path;
        fill(layout::item_mut(self.modify(logical)?, slot));
        Ok(())
    }

    #[inline(never)]
    fn insert_zeros(&mut self, tree: u64, key: DiskKey, size: usize) -> Result<(u64, usize)> {
        let mut path = Path::new();
        self.descend(&mut path, tree, key, Purpose::Grow)?;
        if path.is_found {
            return Err(crate::item::malformed(key));
        }
        self.make_room(tree, &mut path, key, size + ITEM)?;
        let (logical, slot) = path.leaf();
        layout::insert_item(self.modify(logical)?, slot, key, size);
        self.fix_keys(&path, 0, key)?;
        Ok((logical, slot))
    }

    /// Changes the bytes of an item.
    pub(super) fn edit<T>(
        &mut self,
        tree: u64,
        key: DiskKey,
        edit: impl FnOnce(&mut [u8]) -> T,
    ) -> Result<T> {
        let (logical, slot) = self.find_dirty(tree, key)?;
        Ok(edit(layout::item_mut(self.modify(logical)?, slot)))
    }

    #[inline(never)]
    fn find_dirty(&mut self, tree: u64, key: DiskKey) -> Result<(u64, usize)> {
        let mut path = Path::new();
        self.descend(&mut path, tree, key, Purpose::Keep)?;
        if !path.is_found {
            return Err(crate::item::malformed(key));
        }
        Ok(path.leaf())
    }

    /// Adds zero bytes to the end of an item, or removes bytes there. Then `edit` gets
    /// the item.
    pub(super) fn resize(
        &mut self,
        tree: u64,
        key: DiskKey,
        size: usize,
        edit: impl FnOnce(&mut [u8]),
    ) -> Result<()> {
        let (logical, slot) = self.change_size(tree, key, size)?;
        edit(layout::item_mut(self.modify(logical)?, slot));
        Ok(())
    }

    #[inline(never)]
    fn change_size(&mut self, tree: u64, key: DiskKey, size: usize) -> Result<(u64, usize)> {
        let mut path = Path::new();
        self.descend(&mut path, tree, key, Purpose::Grow)?;
        if !path.is_found {
            return Err(crate::item::malformed(key));
        }
        let (logical, slot) = path.leaf();
        let old = layout::item_size(self.dirty(logical)?, slot);
        if size > old {
            self.make_room(tree, &mut path, key, size - old)?;
            let (logical, slot) = path.leaf();
            layout::grow_item(self.modify(logical)?, slot, size - old);
        } else {
            layout::shrink_item(self.modify(logical)?, slot, old - size);
        }
        Ok(path.leaf())
    }

    /// Gives an item another key that has the same place in the order.
    pub(super) fn change_key(&mut self, tree: u64, old: DiskKey, new: DiskKey) -> Result<()> {
        let mut path = Path::new();
        self.descend(&mut path, tree, old, Purpose::Keep)?;
        if !path.is_found {
            return Err(crate::item::malformed(old));
        }
        let (logical, slot) = path.leaf();
        let block = self.modify(logical)?;
        layout::set_key(block, slot, new);
        let is_sorted = (slot == 0 || layout::key(block, slot - 1) < new)
            && (slot + 1 >= layout::count(block) || new < layout::key(block, slot + 1));
        if !is_sorted {
            return Err(crate::item::malformed(new));
        }
        self.fix_keys(&path, 0, new)
    }

    /// Removes an item.
    #[inline(never)]
    pub(super) fn remove(&mut self, tree: u64, key: DiskKey) -> Result<()> {
        let mut path = Path::new();
        if self.remove_from_leaf(&mut path, tree, key)? {
            self.balance(tree, &mut path)?;
        }
        Ok(())
    }

    /// Removes an item. Returns whether its leaf is small now.
    #[inline(never)]
    fn remove_from_leaf(&mut self, path: &mut Path, tree: u64, key: DiskKey) -> Result<bool> {
        self.descend(path, tree, key, Purpose::Keep)?;
        if !path.is_found {
            return Err(crate::item::malformed(key));
        }
        let (logical, slot) = path.leaf();
        let block = self.modify(logical)?;
        layout::remove_item(block, slot);
        let is_small = layout::used_space(block) < layout::capacity(block) / 3;
        if slot == 0 && layout::count(block) > 0 {
            let first = layout::key(block, 0);
            self.fix_keys(path, 0, first)?;
        }
        Ok(is_small)
    }

    /// Joins small blocks with their neighbors, from the leaf to the root.
    #[inline(never)]
    fn balance(&mut self, tree: u64, path: &mut Path) -> Result<()> {
        let index = self.root_index(tree)?;
        let root = self.state.roots[index];
        let mut level = 0;
        while level + 1 < path.levels {
            let (logical, _) = path.steps[level];
            let level_number = u8::try_from(level).map_err(|_| BtrfsError::IntegerOverflow)?;
            if layout::count(self.dirty(logical)?) == 0 {
                self.remove_child(path, level)?;
                self.free_node(tree, logical, level_number)?;
            } else if !self.is_small(logical)? || !self.join(&root, path, level)? {
                break;
            }
            level += 1;
        }
        self.lower_root(tree, path)
    }

    /// Removes the pointer to the block of the path at `level`.
    #[inline(never)]
    fn remove_child(&mut self, path: &Path, level: usize) -> Result<()> {
        let (parent, slot) = path.steps[level + 1];
        let block = self.modify(parent)?;
        layout::remove_pointer(block, slot);
        if slot == 0 && layout::count(block) > 0 {
            let first = layout::key(block, 0);
            self.fix_keys(path, level + 1, first)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn is_small(&self, logical: u64) -> Result<bool> {
        let block = self.dirty(logical)?;
        Ok(if layout::level(block) == 0 {
            layout::used_space(block) < layout::capacity(block) / 3
        } else {
            layout::count(block) < layout::max_pointers(block) / 4
        })
    }

    /// Whether the records of a dirty block and of another one fit in one block.
    #[inline(never)]
    fn fits_in_one(&self, root: &Root, logical: u64, other: &BlockPointer) -> Result<bool> {
        let block = self.dirty(logical)?;
        let other = self.view().block(other, root.id)?;
        Ok(if layout::level(block) == 0 {
            layout::used_space(block) + layout::used_space(&other) <= layout::capacity(block)
        } else {
            layout::count(block) + layout::count(&other) <= layout::max_pointers(block)
        })
    }

    /// Adds the records of the dirty block `right` to the end of `left`.
    #[inline(never)]
    fn append_block(&mut self, left: u64, right: u64) -> Result<()> {
        let data = self.take_content(right)?;
        let result = self.modify(left).map(|left| layout::append(left, &data));
        self.put_back(right, data);
        result
    }

    /// Joins a block with the one before or after it, if both fit in one.
    #[inline(never)]
    fn join(&mut self, root: &Root, path: &mut Path, level: usize) -> Result<bool> {
        let (logical, _) = path.steps[level];
        let (parent, slot) = path.steps[level + 1];
        let count = layout::count(self.dirty(parent)?);
        let neighbors = [
            slot.checked_sub(1),
            Some(slot + 1).filter(|slot| *slot < count),
        ];
        for neighbor in neighbors.into_iter().flatten() {
            let pointer = View::child(self.dirty(parent)?, neighbor);
            if !self.fits_in_one(root, logical, &pointer)? {
                continue;
            }
            let copy = self.cow(root, &pointer)?;
            // The second one goes into the first one.
            let (left, right) = if neighbor < slot {
                (copy, logical)
            } else {
                (logical, copy)
            };
            self.append_block(left, right)?;
            let kept = neighbor.min(slot);
            let generation = self.state.generation;
            let block = self.modify(parent)?;
            layout::set_pointer(block, kept, left, generation);
            layout::remove_pointer(block, neighbor.max(slot));
            path.steps[level + 1].1 = kept;
            self.free_node(root.id, right, pointer.level)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Makes the only child of the root the root.
    #[inline(never)]
    fn lower_root(&mut self, tree: u64, path: &mut Path) -> Result<()> {
        let index = self.root_index(tree)?;
        while path.levels > 1 {
            let root = self.state.roots[index];
            let top = path.levels - 1;
            let (logical, _) = path.steps[top];
            let level = u8::try_from(top).map_err(|_| BtrfsError::IntegerOverflow)?;
            let block = self.dirty(logical)?;
            match layout::count(block) {
                0 => {
                    let leaf = self.new_node(&root, 0)?;
                    self.set_root(tree, leaf, 0)?;
                    path.levels = 1;
                    return self.free_node(tree, logical, level);
                }
                1 => {
                    let child = View::child(block, 0);
                    let copy = self.cow(&root, &child)?;
                    self.set_root(tree, copy, child.level)?;
                    self.free_node(tree, logical, level)?;
                    path.levels -= 1;
                    path.steps[top - 1].0 = copy;
                }
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    /// Returns the bytes of an item.
    pub(super) fn item(&self, tree: u64, key: DiskKey) -> Result<Option<Vec<u8>>> {
        let root = self.view().root(tree)?;
        let found = self.view().get(&root, key)?;
        Ok(found
            .map(|found| fsmnt_parser_core::memory::try_to_vec(found.data()))
            .transpose()?)
    }
}

/// Chooses where to divide a leaf, so that the item at `slot` gets `needed` more bytes.
/// Without such a place, the result brings the item to an end of a leaf.
fn split_slot(block: &[u8], slot: usize, needed: usize, is_found: bool) -> usize {
    let (count, capacity) = (layout::count(block), layout::capacity(block));
    let all = layout::used_space(block);
    if slot == count {
        // New keys usually come after the old ones, and a full leaf needs no space.
        return count;
    }
    let mut best = None;
    for middle in 1..count {
        let left = layout::used_before(block, middle);
        let right = all - left;
        // A new item can go to the end of the left part.
        let goes_left = slot < middle || slot == middle && !is_found;
        let larger = if goes_left {
            (left + needed).max(right)
        } else {
            left.max(right + needed)
        };
        if larger <= capacity && best.is_none_or(|(size, _)| larger < size) {
            best = Some((larger, middle));
        }
    }
    match best {
        Some((_, middle)) => middle,
        // The next turn divides the other side.
        None if slot > 0 || !is_found => slot,
        None => 1,
    }
}

/// The extent of a file extent item, and the place of its start in the file. Returns
/// `None` for other items, holes and inline data.
pub(super) fn data_extent(key: DiskKey, data: &[u8]) -> Result<Option<(Target, u64)>> {
    use fsmnt_parser_core::bytes::le_u64;

    if key.item_type != EXTENT_DATA_KEY {
        return Ok(None);
    }
    if data.len() <= super::extents::KIND {
        return Err(crate::item::malformed(key));
    }
    if data[super::extents::KIND] == super::extents::INLINE {
        return Ok(None);
    }
    if data.len() != super::extents::SIZE {
        return Err(crate::item::malformed(key));
    }
    let logical = le_u64(data, super::extents::LOGICAL);
    if logical == 0 {
        return Ok(None);
    }
    let target = Target {
        logical,
        length: le_u64(data, super::extents::DISK_LENGTH),
        level: None,
    };
    // Linux also lets this number wrap around.
    let offset = key
        .offset
        .wrapping_sub(le_u64(data, super::extents::OFFSET));
    Ok(Some((target, offset)))
}
