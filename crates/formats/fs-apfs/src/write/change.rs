//! One change of the metadata: all of it, or nothing.

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::ControlFlow;

use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use super::bytes::u64_at;
use super::node::{Entry, Shape, borrowed};
use super::runs::Run;
use super::{ApfsHandle, Metadata, Numbers};
use crate::btree::{BtreeInfo, BtreeNode, MAX_BTREE_DEPTH};
use crate::catalog::{JKey, JObjType, j_key_header_cmp};
use crate::checksum::require_valid_block;
use crate::error::{ApfsError, Result};
use crate::io::ReadAt;
use crate::object::ObjPhys;

/// A tree of the volume, or the map of the container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Tree {
    /// The files and directories. Its nodes are virtual objects.
    Catalog,
    /// The owners of the blocks with file data.
    Extents,
    /// The places of the virtual objects of the volume.
    VolumeMap,
    /// The places of the volume superblocks.
    ContainerMap,
}

impl Tree {
    const fn subtype(self) -> u32 {
        match self {
            Self::Catalog => 0x0E,
            Self::Extents => 0x0F,
            Self::VolumeMap | Self::ContainerMap => 0x0B,
        }
    }
}

const fn malformed(reason: &'static str) -> ApfsError {
    ApfsError::Malformed {
        structure: "btree_node_phys_t",
        reason,
    }
}

/// Compares two keys of the catalog. `is_hashed` tells how the directories store names.
fn compare_records(left: &[u8], right: &[u8], is_hashed: bool) -> Ordering {
    j_key_header_cmp(left, right).then_with(|| {
        let rest = |key: &'_ [u8]| -> (u64, usize) {
            match JKey::parse(key).map(|key| key.kind) {
                Ok(JObjType::DirRec) if is_hashed => {
                    let word = key.get(8..).and_then(|rest| rest.first_chunk());
                    (word.map_or(0, |word| u32::from_le_bytes(*word).into()), 12)
                }
                Ok(JObjType::DirRec | JObjType::Xattr) => (0, 10),
                _ => (u64_at(key, 8).unwrap_or(0), 16),
            }
        };
        let ((left_word, left_name), (right_word, right_name)) = (rest(left), rest(right));
        let name = |key: &'_ [u8], from: usize| key.len().min(from);
        left_word
            .cmp(&right_word)
            .then_with(|| left[name(left, left_name)..].cmp(&right[name(right, right_name)..]))
    })
}

fn compare_pairs(left: &[u8], right: &[u8]) -> Ordering {
    let pair = |key: &[u8]| (u64_at(key, 0).unwrap_or(0), u64_at(key, 8).unwrap_or(0));
    pair(left).cmp(&pair(right))
}

pub(super) fn compare(tree: Tree, is_hashed: bool, left: &[u8], right: &[u8]) -> Ordering {
    match tree {
        Tree::Catalog => compare_records(left, right, is_hashed),
        Tree::Extents => j_key_header_cmp(left, right),
        Tree::VolumeMap | Tree::ContainerMap => compare_pairs(left, right),
    }
}

/// A node on the way from the root to a leaf.
pub(super) struct Step {
    link: u64,
    node: BtreeNode,
    index: u32,
}

/// Reads the trees of the next checkpoint.
pub(super) trait Nodes {
    fn metadata(&self) -> &Metadata;

    fn numbers(&self) -> &Numbers;

    /// Returns a node that is not on the source yet, or reads it.
    fn node_at(&self, place: u64) -> Result<BtreeNode>;

    /// Returns the place of a virtual object that this transaction moved. Zero is the
    /// place of a removed one.
    fn new_place(&self, oid: u64) -> Option<u64>;

    /// Returns the place of a virtual object, and the transaction that put it there.
    fn place(&self, oid: u64) -> Result<(u64, u64)> {
        let missing = || ApfsError::NotFound {
            what: "catalog tree node",
        };
        if let Some(place) = self.new_place(oid) {
            return if place == 0 {
                Err(missing())
            } else {
                Ok((place, self.metadata().xid))
            };
        }
        let found = self.floor(Tree::VolumeMap, &pair(oid, u64::MAX))?;
        let (key, value) = found.ok_or_else(missing)?;
        // The first bit of the flags tells that the object is not there any more.
        if u64_at(&key, 0)? != oid || u64_at(&value, 0)? & 1 != 0 {
            return Err(missing());
        }
        Ok((u64_at(&value, 8)?, u64_at(&key, 8)?))
    }

    fn root(&self, tree: Tree) -> u64 {
        match tree {
            Tree::Catalog => self.metadata().catalog,
            Tree::Extents => self.numbers().extents,
            Tree::VolumeMap => self.numbers().volume_map,
            Tree::ContainerMap => self.numbers().container_map,
        }
    }

    fn node(&self, tree: Tree, link: u64) -> Result<BtreeNode> {
        let place = match tree {
            Tree::Catalog => self.place(link)?.0,
            _ => link,
        };
        self.node_at(place)
    }

    fn root_node(&self, tree: Tree) -> Result<(BtreeNode, Shape, BtreeInfo)> {
        let node = self.node(tree, self.root(tree))?;
        let info = node.btree_info()?;
        let info = info.ok_or(malformed("the root of a tree is no root"))?;
        let shape = Shape::of(&info, tree.subtype(), self.metadata().block_size as usize)?;
        Ok((node, shape, info))
    }

    /// Goes to the first entry that is not before `key`, or to the end of a leaf.
    fn seek(&self, tree: Tree, key: &[u8]) -> Result<(Vec<Step>, Shape, bool)> {
        let (root, shape, _) = self.root_node(tree)?;
        let mut path = Vec::new();
        let mut step = Step {
            link: self.root(tree),
            node: root,
            index: 0,
        };
        let is_hashed = self.metadata().is_hashed;
        loop {
            let found = shape.search(&step.node, key, |left, right| {
                compare(tree, is_hashed, left, right)
            });
            let (index, is_found) = found?;
            if step.node.is_leaf() {
                step.index = index;
                try_push(&mut path, step)?;
                return Ok((path, shape, is_found));
            }
            step.index = if is_found {
                index
            } else {
                index.saturating_sub(1)
            };
            let child = self.child(tree, &step, &shape)?;
            try_push(&mut path, step)?;
            step = child;
        }
    }

    fn child(&self, tree: Tree, step: &Step, shape: &Shape) -> Result<Step> {
        let link = shape.link(&step.node, step.index)?;
        let node = self.node(tree, link)?;
        // This also ends each path.
        if node.level().checked_add(1) != Some(step.node.level())
            || node.is_root()
            || node.is_leaf() != (node.level() == 0)
            || u32::from(step.node.level()) >= MAX_BTREE_DEPTH
        {
            return Err(malformed("a node has the wrong level"));
        }
        Ok(Step {
            link,
            node,
            index: 0,
        })
    }

    /// Returns a copy of the value of `key`.
    fn get(&self, tree: Tree, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let (path, shape, is_found) = self.seek(tree, key)?;
        match path.last() {
            Some(leaf) if is_found => {
                let (_, value) = shape.entry(&leaf.node, leaf.index)?;
                Ok(Some(try_to_vec(value.unwrap_or_default())?))
            }
            _ => Ok(None),
        }
    }

    /// Returns the last entry that is not after `key`.
    fn floor(&self, tree: Tree, key: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let (mut path, shape, is_found) = self.seek(tree, key)?;
        if !is_found {
            while path.last().is_some_and(|step| step.index == 0) {
                path.pop();
            }
            let Some(step) = path.last_mut() else {
                return Ok(None);
            };
            step.index -= 1;
            while let Some(step) = path.last()
                && !step.node.is_leaf()
            {
                let mut child = self.child(tree, step, &shape)?;
                child.index = child.node.key_count().saturating_sub(1);
                try_push(&mut path, child)?;
            }
        }
        let Some(leaf) = path.last() else {
            return Ok(None);
        };
        let (key, value) = shape.entry(&leaf.node, leaf.index)?;
        Ok(Some((
            try_to_vec(key)?,
            try_to_vec(value.unwrap_or_default())?,
        )))
    }

    /// Calls `visit` with each entry that is not before `key`, in order.
    fn scan(
        &self,
        tree: Tree,
        key: &[u8],
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<()>>,
    ) -> Result<()> {
        let (mut path, shape, _) = self.seek(tree, key)?;
        while let Some(step) = path.last_mut() {
            if step.index >= step.node.key_count() {
                path.pop();
                if let Some(parent) = path.last_mut() {
                    parent.index += 1;
                }
                continue;
            }
            if step.node.is_leaf() {
                let (key, value) = shape.entry(&step.node, step.index)?;
                if visit(key, value.unwrap_or_default())?.is_break() {
                    return Ok(());
                }
                step.index += 1;
            } else {
                let child = self.child(tree, step, &shape)?;
                try_push(&mut path, child)?;
            }
        }
        Ok(())
    }
}

/// The key of an object map.
pub(super) fn pair(first: u64, second: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&first.to_le_bytes());
    key[8..].copy_from_slice(&second.to_le_bytes());
    key
}

fn fetch<S: ReadAt>(metadata: &Metadata, source: &S, place: u64) -> Result<BtreeNode> {
    let key = u128::from(place);
    if let Some(node) = metadata.cache.get(key) {
        return Ok(node);
    }
    let mut block = try_zeroed(metadata.block_size as usize)?;
    let offset = place.checked_mul(metadata.block_size.into());
    let offset = offset.ok_or(malformed("the address of a node is too large"))?;
    source.read_exact_at(offset, &mut block)?;
    require_valid_block(&block, place)?;
    let node = BtreeNode::parse(block)?;
    metadata.cache.insert(key, &node);
    Ok(node)
}

/// The metadata while nobody changes it.
pub(super) struct View<'m, S> {
    pub(super) metadata: &'m Metadata,
    pub(super) source: &'m S,
}

impl<S: ReadAt> Nodes for View<'_, S> {
    fn metadata(&self) -> &Metadata {
        self.metadata
    }

    fn numbers(&self) -> &Numbers {
        &self.metadata.numbers
    }

    fn node_at(&self, place: u64) -> Result<BtreeNode> {
        match self.metadata.node_in_memory(place) {
            Some(node) => Ok(node.clone()),
            None => fetch(self.metadata, self.source, place),
        }
    }

    fn new_place(&self, oid: u64) -> Option<u64> {
        self.metadata.places.get(oid).copied()
    }
}

/// Values by their number, in order.
#[derive(Debug)]
pub(super) struct Numbered<T>(Vec<(u64, T)>);

impl<T> Default for Numbered<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Numbered<T> {
    pub(super) const fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn get(&self, number: u64) -> Option<&T> {
        let index = self.0.binary_search_by_key(&number, |(own, _)| *own);
        index.ok().map(|index| &self.0[index].1)
    }

    /// Makes room for `count` more values, so that [`put`](Self::put) cannot fail.
    fn reserve(&mut self, count: usize) -> Result<()> {
        Ok(self.0.try_reserve(count)?)
    }

    fn put(&mut self, number: u64, value: T) {
        match self.0.binary_search_by_key(&number, |(own, _)| *own) {
            Ok(index) => self.0[index].1 = value,
            Err(index) => self.0.insert(index, (number, value)),
        }
    }

    fn insert(&mut self, number: u64, value: T) -> Result<()> {
        self.reserve(1)?;
        self.put(number, value);
        Ok(())
    }

    fn remove(&mut self, run: Run) {
        let start = self.0.partition_point(|(own, _)| *own < run.start);
        let end = self.0.partition_point(|(own, _)| *own < run.end());
        self.0.drain(start..end);
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &(u64, T)> {
        self.0.iter()
    }
}

/// A change that is not part of the next checkpoint yet. Without
/// [`finish`](Self::finish), it leaves nothing behind.
pub(super) struct Change<'m, S> {
    pub(super) metadata: &'m mut Metadata,
    source: &'m S,
    pub(super) numbers: Numbers,
    nodes: Numbered<BtreeNode>,
    places: Numbered<u64>,
    /// New blocks, which this change took.
    taken: Vec<Run>,
    /// New blocks with data, which a request took before.
    adopted: Vec<Run>,
    freed: Vec<Run>,
    /// Blocks that a handle of a removed file still reads.
    held: Vec<Run>,
    /// Blocks that no handle of a removed file reads any more.
    pub(super) let_go: Vec<Run>,
    /// The blocks that stay free for the next checkpoint.
    keep: u64,
    /// An object that loses its last name.
    pub(super) removed: Option<u64>,
    /// A handle that gets a new file, and its inode.
    pub(super) created: Option<(ApfsHandle, u64)>,
}

impl<S: ReadAt> Nodes for Change<'_, S> {
    fn metadata(&self) -> &Metadata {
        self.metadata
    }

    fn numbers(&self) -> &Numbers {
        &self.numbers
    }

    fn node_at(&self, place: u64) -> Result<BtreeNode> {
        let own = self.nodes.get(place);
        match own.or_else(|| self.metadata.node_in_memory(place)) {
            Some(node) => Ok(node.clone()),
            None => fetch(self.metadata, self.source, place),
        }
    }

    fn new_place(&self, oid: u64) -> Option<u64> {
        let own = self.places.get(oid);
        own.or_else(|| self.metadata.places.get(oid)).copied()
    }
}

impl<S> Drop for Change<'_, S> {
    fn drop(&mut self) {
        for run in &self.taken {
            self.metadata.space.give(*run);
        }
    }
}

/// What an edit does to the facts of a tree.
#[derive(Default)]
struct Counts {
    keys: i64,
    nodes: i64,
    longest_key: usize,
    longest_value: usize,
}

/// New entries in the place of old ones.
struct Patch {
    index: usize,
    removed: usize,
    items: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<'m, S: ReadAt> Change<'m, S> {
    pub(super) fn new(metadata: &'m mut Metadata, source: &'m S, keep: u64) -> Self {
        Self {
            numbers: metadata.numbers,
            metadata,
            source,
            nodes: Numbered::default(),
            places: Numbered::default(),
            taken: Vec::new(),
            adopted: Vec::new(),
            freed: Vec::new(),
            held: Vec::new(),
            let_go: Vec::new(),
            keep,
            removed: None,
            created: None,
        }
    }

    /// Makes the change a part of the next checkpoint.
    #[inline(never)]
    pub(super) fn finish(&mut self) -> Result<()> {
        let metadata = &mut *self.metadata;
        metadata.nodes.reserve(self.nodes.len())?;
        metadata.places.reserve(self.places.len())?;
        let freed = self.freed.len() + self.held.len();
        let fresh = self.taken.len() + self.adopted.len();
        metadata.fresh.reserve(fresh + freed)?;
        let parts: usize = self
            .freed
            .iter()
            .map(|&run| metadata.fresh.parts(run).count() + 1)
            .sum();
        // The new blocks can also split a run.
        metadata.pending.reserve(parts + fresh + freed)?;
        metadata.held.reserve(self.held.len() + self.let_go.len())?;

        // Nothing fails from here on.
        for run in self.taken.drain(..) {
            metadata.fresh.put(run);
        }
        for run in self.adopted.drain(..) {
            metadata.reserved.cut(run);
            metadata.space.touch(run);
            metadata.fresh.put(run);
        }
        for (place, node) in self.nodes.0.drain(..) {
            metadata.nodes.put(place, node);
        }
        for (oid, place) in self.places.0.drain(..) {
            metadata.places.put(oid, place);
        }
        for run in self.freed.drain(..) {
            metadata.nodes.remove(run);
            metadata.free(run);
        }
        for run in self.held.drain(..) {
            metadata.fresh.cut(run);
            metadata.pending.put(run);
            metadata.held.put(run);
        }
        for run in self.let_go.drain(..) {
            metadata.held.cut(run);
        }
        metadata.numbers = self.numbers;
        metadata.changes += 1;
        if let Some(number) = self.removed {
            metadata.note_removed(number);
        }
        if let Some((handle, number)) = &self.created {
            metadata.note_created(handle, *number);
        }
        Ok(())
    }

    /// Takes one block for metadata. `is_volume` tells whether the volume has it.
    pub(super) fn take_block(&mut self, is_volume: bool) -> Result<u64> {
        if self.metadata.space.free() <= self.keep {
            return Err(ApfsError::NoSpace);
        }
        self.taken.try_reserve(1)?;
        let run = self.metadata.space.take(self.source, 1)?;
        let run = run.ok_or(ApfsError::NoSpace)?;
        self.taken.push(run);
        if is_volume {
            self.numbers.count_taken(1);
        }
        Ok(run.start)
    }

    /// Frees a block of metadata.
    pub(super) fn free_block(&mut self, place: u64, is_volume: bool) -> Result<()> {
        let run = Run {
            start: place,
            length: 1,
        };
        if is_volume {
            self.numbers.count_freed(1);
        }
        Ok(try_push(&mut self.freed, run)?)
    }

    /// Makes blocks with data a part of the volume, which a request reserved.
    pub(super) fn adopt(&mut self, runs: &[Run]) -> Result<()> {
        self.adopted.try_reserve(runs.len())?;
        self.adopted.extend_from_slice(runs);
        self.numbers
            .count_taken(runs.iter().map(|run| run.length).sum());
        Ok(())
    }

    /// Frees blocks with data. If `is_held`, a handle still reads them.
    pub(super) fn free_data(&mut self, run: Run, is_held: bool) -> Result<()> {
        self.numbers.count_freed(run.length);
        let list = if is_held {
            &mut self.held
        } else {
            &mut self.freed
        };
        Ok(try_push(list, run)?)
    }

    /// Stores the value of a key, which can be a new one.
    pub(super) fn put(&mut self, tree: Tree, key: &[u8], value: &[u8]) -> Result<()> {
        self.edit(tree, key, Some(value)).map(drop)
    }

    /// Removes a key. Returns whether it was there.
    pub(super) fn delete(&mut self, tree: Tree, key: &[u8]) -> Result<bool> {
        self.edit(tree, key, None)
    }

    fn edit(&mut self, tree: Tree, key: &[u8], value: Option<&[u8]>) -> Result<bool> {
        let (mut steps, shape, is_found) = self.seek(tree, key)?;
        if value.is_none() && !is_found {
            return Ok(false);
        }
        let mut counts = Counts::default();
        let mut items = Vec::new();
        if let Some(value) = value {
            try_push(&mut items, (try_to_vec(key)?, try_to_vec(value)?))?;
            counts.longest_key = key.len();
            counts.longest_value = value.len();
        }
        counts.keys = i64::from(value.is_some()) - i64::from(is_found);
        let Some(mut step) = steps.pop() else {
            return Ok(false);
        };
        let mut patch = Patch {
            index: step.index as usize,
            removed: usize::from(is_found),
            items,
        };
        while let Some(parent) = steps.pop() {
            let parts = self.store_node(tree, &step, &patch, &shape, &mut counts)?;
            let (old_key, _) = shape.entry(&parent.node, parent.index)?;
            let is_same = matches!(
                parts.as_slice(),
                [(key, link)] if key == old_key && link[..] == step.link.to_le_bytes()
            );
            if is_same {
                // The nodes above do not change, apart from the facts in the root.
                let root = steps.into_iter().next().unwrap_or(parent);
                let nothing = Patch {
                    index: 0,
                    removed: 0,
                    items: Vec::new(),
                };
                self.store_root(tree, &root, &nothing, &shape, &mut counts)?;
                return Ok(is_found);
            }
            patch = Patch {
                index: parent.index as usize,
                removed: 1,
                items: parts,
            };
            step = parent;
        }
        self.store_root(tree, &step, &patch, &shape, &mut counts)?;
        Ok(is_found)
    }

    /// Stores a node that is no root. Returns the first keys and the links of the nodes
    /// that are there then: none, one or several.
    // Not inline: `store_root` needs the stack too.
    #[inline(never)]
    fn store_node(
        &mut self,
        tree: Tree,
        step: &Step,
        patch: &Patch,
        shape: &Shape,
        counts: &mut Counts,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let level = step.node.level();
        let entries = patched(shape, &step.node, patch)?;
        if entries.is_empty() {
            self.delete_node(tree, step.link)?;
            counts.nodes -= 1;
            return Ok(Vec::new());
        }
        let at_end = patch.index + 1 >= entries.len();
        let mut parts = Vec::new();
        let mut rest = entries.as_slice();
        while !rest.is_empty() {
            let count = shape.split(rest, level, at_end)?;
            let (part, later) = rest.split_at(count);
            let link = if parts.is_empty() {
                self.replace_node(tree, step, level, part, shape, None)?
            } else {
                counts.nodes += 1;
                self.create_node(tree, level, part, shape)?
            };
            let key = try_to_vec(part[0].0)?;
            try_push(&mut parts, (key, try_to_vec(&link.to_le_bytes())?))?;
            rest = later;
        }
        Ok(parts)
    }

    fn store_root(
        &mut self,
        tree: Tree,
        step: &Step,
        patch: &Patch,
        shape: &Shape,
        counts: &mut Counts,
    ) -> Result<()> {
        let mut info = step
            .node
            .btree_info()?
            .ok_or(malformed("the root of a tree is no root"))?;
        let mut level = step.node.level();
        let entries = patched(shape, &step.node, patch)?;
        let mut entries = entries;
        let mut items = Vec::new();
        if entries.is_empty() {
            level = 0;
        } else if !shape.fits(&entries, level, true) {
            let at_end = patch.index + 1 >= entries.len();
            let mut rest = entries.as_slice();
            while !rest.is_empty() {
                let count = shape.split(rest, level, at_end)?;
                let (part, later) = rest.split_at(count);
                let link = self.create_node(tree, level, part, shape)?;
                counts.nodes += 1;
                let key = try_to_vec(part[0].0)?;
                try_push(&mut items, (key, try_to_vec(&link.to_le_bytes())?))?;
                rest = later;
            }
            level += 1;
            entries = borrowed(&items)?;
        }

        // A root with one child takes its place, if the entries fit.
        let mut child = None;
        if level > 0 && entries.len() == 1 && items.is_empty() {
            let link = entries[0].1.map_or(Ok(0), |link| u64_at(link, 0))?;
            let node = self.node(tree, link)?;
            if shape.fits(&shape.entries(&node)?, node.level(), true) {
                self.delete_node(tree, link)?;
                counts.nodes -= 1;
                level = node.level();
                child = Some(node);
            }
        }
        if let Some(node) = &child {
            entries = shape.entries(node)?;
        }

        info.key_count = info.key_count.saturating_add_signed(counts.keys);
        info.node_count = info.node_count.saturating_add_signed(counts.nodes);
        let longest = |old: u32, new: usize| old.max(u32::try_from(new).unwrap_or(u32::MAX));
        info.longest_key = longest(info.longest_key, counts.longest_key);
        info.longest_val = longest(info.longest_val, counts.longest_value);
        let link = self.replace_node(tree, step, level, &entries, shape, Some(&info))?;
        match tree {
            Tree::Catalog => {}
            Tree::Extents => self.numbers.extents = link,
            Tree::VolumeMap => self.numbers.volume_map = link,
            Tree::ContainerMap => self.numbers.container_map = link,
        }
        Ok(())
    }

    /// Stores new entries for a node. It moves, unless this transaction made its block.
    fn replace_node(
        &mut self,
        tree: Tree,
        step: &Step,
        level: u16,
        entries: &[Entry<'_>],
        shape: &Shape,
        info: Option<&BtreeInfo>,
    ) -> Result<u64> {
        let xid = self.metadata.xid;
        let is_volume = tree != Tree::ContainerMap;
        let (oid, place) = if tree == Tree::Catalog {
            let (old, old_xid) = self.place(step.link)?;
            if old_xid == xid {
                (step.link, old)
            } else {
                let place = self.take_block(true)?;
                if old_xid > self.metadata.snapshot {
                    self.free_block(old, true)?;
                }
                self.places.insert(step.link, place)?;
                (step.link, place)
            }
        } else if ObjPhys::parse(step.node.bytes())?.xid == xid {
            (step.link, step.link)
        } else {
            let place = self.take_block(is_volume)?;
            self.free_block(step.link, is_volume)?;
            (place, place)
        };
        let block = shape.encode((oid, xid), level, entries, info)?;
        self.nodes.insert(place, BtreeNode::parse(block)?)?;
        Ok(oid)
    }

    fn create_node(
        &mut self,
        tree: Tree,
        level: u16,
        entries: &[Entry<'_>],
        shape: &Shape,
    ) -> Result<u64> {
        let place = self.take_block(tree != Tree::ContainerMap)?;
        let oid = if tree == Tree::Catalog {
            let oid = self.numbers.next_oid;
            self.numbers.next_oid += 1;
            self.places.insert(oid, place)?;
            oid
        } else {
            place
        };
        let block = shape.encode((oid, self.metadata.xid), level, entries, None)?;
        self.nodes.insert(place, BtreeNode::parse(block)?)?;
        Ok(oid)
    }

    fn delete_node(&mut self, tree: Tree, link: u64) -> Result<()> {
        if tree != Tree::Catalog {
            return self.free_block(link, tree != Tree::ContainerMap);
        }
        let (place, xid) = self.place(link)?;
        if xid > self.metadata.snapshot {
            self.free_block(place, true)?;
        }
        self.places.insert(link, 0)
    }
}

/// The entries of a node after a patch.
fn patched<'n>(shape: &Shape, node: &'n BtreeNode, patch: &'n Patch) -> Result<Vec<Entry<'n>>> {
    let mut entries = shape.entries(node)?;
    let new = borrowed(&patch.items)?;
    entries.try_reserve(new.len())?;
    entries.splice(patch.index..patch.index + patch.removed, new);
    Ok(entries)
}
