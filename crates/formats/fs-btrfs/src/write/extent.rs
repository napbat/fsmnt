//! The items of the extent tree: how many users an extent has, and who they are.
//!
//! An item holds its first users itself. When it has no space for more, the others
//! get items of their own after it.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u32, le_u64};
use fsmnt_parser_core::crc32c_update;
use fsmnt_parser_core::memory::{try_resize, try_to_vec, try_zeroed};

use super::layout;
use super::refs::{Head, Target, User};
use super::space::Extent;
use super::state::{Change, View};
use crate::item::malformed;
use crate::{BtrfsError, DiskKey, Result};

pub(super) const EXTENT_TREE: u64 = 2;

const EXTENT_ITEM: u8 = 168;
const METADATA_ITEM: u8 = 169;
/// An item of a volume with simple quotas.
const OWNER: u8 = 172;
const TREE_BLOCK: u8 = 176;
const DATA: u8 = 178;
const SHARED_BLOCK: u8 = 182;
const SHARED_DATA: u8 = 184;

/// The offsets in an item, and its size without users.
const GENERATION: usize = 8;
const FLAGS: usize = 16;
const HEADER: usize = 24;
/// The first key and the level of a tree block, in items of the older kind.
const TREE_INFO: usize = 18;

const FLAG_DATA: u64 = 1;
const FLAG_TREE_BLOCK: u64 = 2;
const FLAG_FULL_REFERENCES: u64 = 1 << 8;

/// The sizes of the users of data: three numbers and a count.
const DATA_SIZE: usize = 28;
const COUNT_SIZE: usize = 4;

impl User {
    const fn kind(self) -> u8 {
        match self {
            Self::Tree { .. } => TREE_BLOCK,
            Self::SharedTree { .. } => SHARED_BLOCK,
            Self::Data { .. } => DATA,
            Self::SharedData { .. } => SHARED_DATA,
        }
    }

    /// The offset of its key. It also gives the order of the users in an item.
    fn order(self) -> u64 {
        match self {
            Self::Tree { root } => root,
            Self::SharedTree { parent } | Self::SharedData { parent } => parent,
            Self::Data {
                root,
                inode,
                offset,
            } => {
                let high = crc32c_update(!0, &root.to_le_bytes());
                let low = crc32c_update(!0, &inode.to_le_bytes());
                let low = crc32c_update(low, &offset.to_le_bytes());
                u64::from(high) << 31 ^ u64::from(low)
            }
        }
    }

    /// Writes an item of its own, and returns its size.
    fn store(self, count: u32, bytes: &mut [u8; DATA_SIZE]) -> usize {
        let count = count.to_le_bytes();
        match self {
            Self::Tree { .. } | Self::SharedTree { .. } => 0,
            Self::SharedData { .. } => {
                bytes[..COUNT_SIZE].copy_from_slice(&count);
                COUNT_SIZE
            }
            Self::Data {
                root,
                inode,
                offset,
            } => {
                bytes[..8].copy_from_slice(&root.to_le_bytes());
                bytes[8..16].copy_from_slice(&inode.to_le_bytes());
                bytes[16..24].copy_from_slice(&offset.to_le_bytes());
                bytes[24..].copy_from_slice(&count);
                DATA_SIZE
            }
        }
    }

    /// Whether the bytes of an item, or of a user in it, name this user.
    fn is_in(self, bytes: &[u8]) -> bool {
        match self {
            Self::Data {
                root,
                inode,
                offset,
            } => {
                le_u64(bytes, 0) == root && le_u64(bytes, 8) == inode && le_u64(bytes, 16) == offset
            }
            _ => le_u64(bytes, 0) == self.order(),
        }
    }
}

/// The size of a user in the item of its extent.
const fn inline_size(kind: u8) -> Option<usize> {
    match kind {
        OWNER | TREE_BLOCK | SHARED_BLOCK => Some(9),
        DATA => Some(1 + DATA_SIZE),
        SHARED_DATA => Some(9 + COUNT_SIZE),
        _ => None,
    }
}

/// The item of an extent, in memory.
struct Item {
    key: DiskKey,
    bytes: Vec<u8>,
}

/// A user in an item.
struct Inline {
    at: usize,
    kind: u8,
    size: usize,
}

impl Item {
    fn references(&self) -> u64 {
        le_u64(&self.bytes, 0)
    }

    fn set_references(&mut self, count: u64) {
        self.bytes[..8].copy_from_slice(&count.to_le_bytes());
    }

    fn flags(&self) -> u64 {
        le_u64(&self.bytes, FLAGS)
    }

    fn add_flag(&mut self, flag: u64) {
        let flags = self.flags() | flag;
        self.bytes[FLAGS..FLAGS + 8].copy_from_slice(&flags.to_le_bytes());
    }

    /// The offset of the first user.
    fn start(&self) -> usize {
        if self.key.item_type == EXTENT_ITEM && self.flags() & FLAG_TREE_BLOCK != 0 {
            HEADER + TREE_INFO
        } else {
            HEADER
        }
    }

    fn users(&self) -> impl Iterator<Item = Result<Inline>> {
        let mut at = self.start();
        core::iter::from_fn(move || {
            if at >= self.bytes.len() {
                return None;
            }
            let kind = self.bytes[at];
            let size = inline_size(kind).filter(|size| at + size <= self.bytes.len());
            let Some(size) = size else {
                at = self.bytes.len();
                return Some(Err(malformed(self.key)));
            };
            at += size;
            Some(Ok(Inline {
                at: at - size,
                kind,
                size,
            }))
        })
    }

    /// The uses of one user in the item.
    fn count_at(&self, user: &Inline) -> u64 {
        match user.kind {
            OWNER => 0,
            DATA | SHARED_DATA => u64::from(le_u32(&self.bytes, user.at + user.size - COUNT_SIZE)),
            _ => 1,
        }
    }

    /// The order of a user of data: the hash of its numbers.
    fn order_at(&self, user: &Inline) -> u64 {
        let number = |index: usize| le_u64(&self.bytes, user.at + 1 + index * 8);
        if user.kind == DATA {
            User::Data {
                root: number(0),
                inode: number(1),
                offset: number(2),
            }
            .order()
        } else {
            number(0)
        }
    }

    /// Finds a user, or the offset for it.
    fn find(&self, wanted: User) -> Result<Result<Inline, usize>> {
        for user in self.users() {
            let user = user?;
            if user.kind < wanted.kind() {
                continue;
            }
            if user.kind > wanted.kind() || self.order_at(&user) < wanted.order() {
                return Ok(Err(user.at));
            }
            if wanted.is_in(&self.bytes[user.at + 1..]) {
                return Ok(Ok(user));
            }
        }
        Ok(Err(self.bytes.len()))
    }

    /// Whether some users have items of their own.
    fn has_keyed_users(&self) -> Result<bool> {
        let mut count = 0;
        for user in self.users() {
            count += self.count_at(&user?);
        }
        Ok(count < self.references())
    }

    fn insert(&mut self, at: usize, user: User, count: u32) -> Result<()> {
        let size = inline_size(user.kind()).ok_or(BtrfsError::IntegerOverflow)?;
        let old = self.bytes.len();
        try_resize(&mut self.bytes, old + size)?;
        self.bytes.copy_within(at..old, at + size);
        self.bytes[at] = user.kind();
        let mut value = [0; DATA_SIZE];
        let length = user.store(count, &mut value);
        let mut rest = at + 1;
        if user.kind() != DATA {
            self.bytes[rest..rest + 8].copy_from_slice(&user.order().to_le_bytes());
            rest += 8;
        }
        self.bytes[rest..rest + length].copy_from_slice(&value[..length]);
        Ok(())
    }

    fn remove(&mut self, user: &Inline) {
        self.bytes.copy_within(user.at + user.size.., user.at);
        self.bytes.truncate(self.bytes.len() - user.size);
    }
}

fn to_count(count: u64, key: DiskKey) -> Result<u32> {
    u32::try_from(count).map_err(|_| malformed(key))
}

impl View<'_> {
    /// Reads the item of an extent.
    #[inline(never)]
    fn extent_item(self, target: Target) -> Result<Option<Item>> {
        let root = self.main_root(EXTENT_TREE)?;
        let last = DiskKey::range_end(target.logical, METADATA_ITEM);
        let Some(found) = self.last_to(root, last)? else {
            return Ok(None);
        };
        let key = found.key();
        if key.object_id != target.logical
            || !(EXTENT_ITEM..=METADATA_ITEM).contains(&key.item_type)
        {
            return Ok(None);
        }
        let item = Item {
            key,
            bytes: try_to_vec(found.data())?,
        };
        let is_tree = target.level.is_some();
        if item.bytes.len() < HEADER
            || item.bytes.len() < item.start()
            || key.item_type == EXTENT_ITEM && key.offset != target.length
            || (item.flags() & FLAG_TREE_BLOCK != 0) != is_tree
        {
            return Err(malformed(key));
        }
        Ok(Some(item))
    }

    /// Finds the item of a user, and the number of its uses. Without one, it returns the
    /// key for it.
    #[inline(never)]
    fn find_keyed_user(
        self,
        extent: DiskKey,
        user: User,
        adds: bool,
    ) -> Result<(DiskKey, Option<u32>)> {
        let mut key = DiskKey {
            object_id: extent.object_id,
            item_type: user.kind(),
            offset: user.order(),
        };
        let root = self.main_root(EXTENT_TREE)?;
        let mut found = self.first_from(root, key)?;
        while let Some(item) = found {
            let other = item.key();
            if (other.object_id, other.item_type) != (key.object_id, key.item_type) {
                break;
            }
            let size = match user.kind() {
                DATA => DATA_SIZE,
                SHARED_DATA => COUNT_SIZE,
                _ => 0,
            };
            if item.data().len() != size {
                return Err(malformed(other));
            }
            let is_same = if user.kind() == DATA {
                user.is_in(item.data())
            } else {
                other.offset == key.offset
            };
            if is_same {
                let count = match size {
                    0 => 1,
                    _ => le_u32(item.data(), size - COUNT_SIZE),
                };
                return Ok((other, Some(count)));
            }
            if user.kind() != DATA || adds && other.offset != key.offset {
                break;
            }
            // Another user has the same hash. Then the next number is the key.
            if adds {
                key.offset = key.offset.wrapping_add(1);
            }
            found = self.after(root, item)?;
        }
        Ok((key, None))
    }

    /// Returns the number of users of an extent, and whether the children of a tree
    /// block name the block as their user.
    pub(super) fn extent_references(self, target: Target) -> Result<(u64, bool)> {
        let (mut count, mut is_full) = match self.extent_item(target)? {
            Some(item) => (item.references(), item.flags() & FLAG_FULL_REFERENCES != 0),
            None => (0, false),
        };
        if let Some(head) = self.state.references.find(target.logical) {
            count = count.saturating_add_signed(head.delta);
            is_full |= head.uses_full_references;
        }
        if count == 0 {
            return Err(BtrfsError::MalformedItem {
                object_id: target.logical,
                item_type: EXTENT_ITEM,
                offset: target.length,
            });
        }
        Ok((count, is_full))
    }

    /// Whether `user` is the only user of an extent of data, and no snapshot can share
    /// the leaf that names it.
    pub(super) fn is_only_user(
        self,
        target: Target,
        user: User,
        last_snapshot: u64,
    ) -> Result<bool> {
        if let Some(head) = self.state.references.find(target.logical) {
            let mut place = head.first_user();
            while let Some((other, count, next)) = self.state.references.user_at(place) {
                if count != 0 && other != user {
                    return Ok(false);
                }
                place = next;
            }
            if head.is_new {
                return Ok(true);
            }
        }
        let Some(item) = self.extent_item(target)? else {
            return Ok(false);
        };
        let count = match item.find(user)? {
            Ok(inline) => item.count_at(&inline),
            Err(_) => 0,
        };
        Ok(count == item.references() && le_u64(&item.bytes, GENERATION) > last_snapshot)
    }
}

impl Change<'_> {
    pub(super) fn extent_references(&self, target: Target) -> Result<(u64, bool)> {
        self.view().extent_references(target)
    }

    /// Brings the changes of references to the extent tree, one time for each extent
    /// that has some now. Returns whether there was one.
    #[inline(never)]
    pub(super) fn run_references(&mut self) -> Result<bool> {
        let mut found = false;
        // This can add more heads.
        for index in 0..self.state.references.heads.len() {
            let head = self.state.references.heads[index];
            if head.is_pending {
                found = true;
                // The blocks of the extent tree can change this head again.
                let is_unused = self.run_head(index, &head)?;
                if is_unused {
                    self.free_extent(&head)?;
                }
            }
        }
        Ok(found)
    }

    /// Brings the changes of one extent to the extent tree. Returns whether the extent has
    /// no user now.
    #[inline(never)]
    fn run_head(&mut self, index: usize, head: &Head) -> Result<bool> {
        let Some((item, old_size)) = self.count_users(head)? else {
            self.settle_head(index)?;
            return Ok(false);
        };
        // The head is done before the tree changes, which can add to it.
        self.settle_head(index)?;
        if item.references() == 0 {
            if !head.is_new {
                self.remove(EXTENT_TREE, item.key)?;
            }
            return Ok(true);
        }
        let size = item.bytes.len();
        let bytes = &item.bytes;
        if head.is_new {
            self.insert(EXTENT_TREE, item.key, size, |new| {
                new.copy_from_slice(bytes)
            })?;
            self.count_extent(head.target, false)?;
        } else if size == old_size {
            self.edit(EXTENT_TREE, item.key, |new| new.copy_from_slice(bytes))?;
        } else {
            self.resize(EXTENT_TREE, item.key, size, |new| {
                new.copy_from_slice(bytes)
            })?;
        }
        Ok(false)
    }

    /// Returns the new item of an extent, and the size of the old one. Returns `None` for a
    /// new extent without a user.
    #[inline(never)]
    fn count_users(&mut self, head: &Head) -> Result<Option<(Item, usize)>> {
        let target = head.target;
        let old = if head.is_new {
            None
        } else {
            self.view().extent_item(target)?
        };
        let Some(mut item) = (match old {
            Some(item) => Some(item),
            None if head.is_new => self.new_item(head)?,
            None => {
                return Err(BtrfsError::MalformedItem {
                    object_id: target.logical,
                    item_type: EXTENT_ITEM,
                    offset: target.length,
                });
            }
        }) else {
            return Ok(None);
        };
        let old_size = item.bytes.len();
        if head.uses_full_references {
            item.add_flag(FLAG_FULL_REFERENCES);
        }
        // New users first, so that the number does not get to zero in between.
        for adds in [true, false] {
            let mut place = head.first_user();
            while let Some((user, count, next)) = self.state.references.user_at(place) {
                if count != 0 && (count > 0) == adds {
                    if !self.change_user(&mut item, user, count)? {
                        self.change_keyed_user(item.key, user, count)?;
                    }
                }
                place = next;
            }
        }
        Ok(Some((item, old_size)))
    }

    /// Makes the item of a new extent, without users. Returns `None` if nobody uses it.
    fn new_item(&mut self, head: &Head) -> Result<Option<Item>> {
        if head.delta <= 0 {
            return Ok(None);
        }
        let target = head.target;
        let is_short = target.level.is_some() && self.geometry().skinny_metadata;
        let key = DiskKey {
            object_id: target.logical,
            item_type: if is_short { METADATA_ITEM } else { EXTENT_ITEM },
            offset: match target.level {
                Some(level) if is_short => level.into(),
                _ => target.length,
            },
        };
        let mut bytes = try_zeroed(HEADER)?;
        bytes[GENERATION..FLAGS].copy_from_slice(&self.state.generation.to_le_bytes());
        let flag = if target.level.is_some() {
            FLAG_TREE_BLOCK
        } else {
            FLAG_DATA
        };
        bytes[FLAGS..].copy_from_slice(&flag.to_le_bytes());
        if let Some(level) = target.level.filter(|_| !is_short) {
            try_resize(&mut bytes, HEADER + TREE_INFO)?;
            if let Some(block) = self.block_bytes(target.logical)
                && layout::count(block) > 0
            {
                let first = layout::key_bytes(layout::key(block, 0));
                bytes[HEADER..HEADER + TREE_INFO - 1].copy_from_slice(&first);
            }
            bytes[HEADER + TREE_INFO - 1] = level;
        }
        Ok(Some(Item { key, bytes }))
    }

    /// Changes the number of uses of one user. Returns `false` if the user must have an
    /// item of its own.
    #[inline(never)]
    fn change_user(&self, item: &mut Item, user: User, change: i64) -> Result<bool> {
        let key = item.key;
        let references = item
            .references()
            .checked_add_signed(change)
            .ok_or_else(|| malformed(key))?;
        let is_tree = matches!(user, User::Tree { .. } | User::SharedTree { .. });
        let is_done = match item.find(user)? {
            Ok(inline) => {
                let count = item.count_at(&inline).checked_add_signed(change);
                let count = to_count(count.ok_or_else(|| malformed(key))?, key)?;
                if count == 0 {
                    item.remove(&inline);
                } else if is_tree {
                    return Err(malformed(key));
                } else {
                    let end = inline.at + inline.size;
                    item.bytes[end - COUNT_SIZE..end].copy_from_slice(&count.to_le_bytes());
                }
                true
            }
            Err(at) => {
                let largest = (self.geometry().leaf_capacity() >> 4) - layout::ITEM;
                let size = inline_size(user.kind()).unwrap_or(usize::MAX);
                let fits =
                    change > 0 && !item.has_keyed_users()? && item.bytes.len() + size < largest;
                if fits {
                    item.insert(at, user, to_count(change.unsigned_abs(), key)?)?;
                }
                fits
            }
        };
        item.set_references(references);
        Ok(is_done)
    }

    /// Changes a user that has an item of its own.
    #[inline(never)]
    fn change_keyed_user(&mut self, extent: DiskKey, user: User, change: i64) -> Result<()> {
        let (key, old) = self.view().find_keyed_user(extent, user, change > 0)?;
        let count = u64::from(old.unwrap_or(0)).checked_add_signed(change);
        let count = to_count(count.ok_or_else(|| malformed(extent))?, extent)?;
        let mut value = [0; DATA_SIZE];
        let size = user.store(count, &mut value);
        if old.is_none() {
            self.insert(EXTENT_TREE, key, size, |bytes| {
                bytes.copy_from_slice(&value[..size]);
            })
        } else if count == 0 {
            self.remove(EXTENT_TREE, key)
        } else if size == 0 {
            Err(malformed(key))
        } else {
            self.edit(EXTENT_TREE, key, |bytes| {
                bytes.copy_from_slice(&value[..size]);
            })
        }
    }

    /// The bytes of a block that memory has.
    fn block_bytes(&self, logical: u64) -> Option<&[u8]> {
        match self.state.blocks.get(logical) {
            Some(super::state::Entry::Dirty(dirty)) => Some(&dirty.data),
            _ => None,
        }
    }

    /// Ends an extent that the extent tree does not have any more.
    #[inline(never)]
    fn free_extent(&mut self, head: &Head) -> Result<()> {
        let extent = Extent {
            logical: head.target.logical,
            length: head.target.length,
        };
        if head.target.level.is_none() {
            self.remove_checksums(extent)?;
        }
        self.count_extent(head.target, true)?;
        if head.is_born {
            // The last commit does not know it, and no request reads tree blocks without
            // the lock of the metadata.
            self.give(extent)
        } else {
            self.pin(extent)
        }
    }

    /// Changes the number of used bytes of a group, and notes the change for the
    /// free-space tree.
    #[inline(never)]
    fn count_extent(&mut self, target: Target, is_free: bool) -> Result<()> {
        let extent = Extent {
            logical: target.logical,
            length: target.length,
        };
        let index = self.state.space.group_index(extent.logical)?;
        self.change_group(index, |group| {
            group.used = if is_free {
                group.used.saturating_sub(extent.length)
            } else {
                group.used + extent.length
            };
            group.is_dirty = true;
        })?;
        self.note_free_space(extent, is_free)
    }
}
