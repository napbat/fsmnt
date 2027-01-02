//! New subvolumes and snapshots.
//!
//! A snapshot begins with a copy of the root block of its source, so both trees share all
//! other blocks. Each of them copies a block before it changes it.

use fsmnt_parser_core::memory::try_box_with;
use zerocopy::{FromZeros, IntoBytes, U32, U64};

use super::commit::Need;
use super::inode::{BtrfsCreate, MODE_DIRECTORY};
use super::path::{Target, root_of};
use super::state::{Change, Root};
use super::{BtrfsWriter, check_writable};
use crate::io::{ReadAt, WriteAt};
use crate::item::raw::{INODE_ITEM_SIZE, ROOT_ITEM_SIZE, RawInodeItem, RawRootItem};
use crate::item::{
    FIRST_FREE_OBJECT_ID, INODE_ITEM_KEY, ROOT_BACKREF_KEY, ROOT_FLAG_READ_ONLY, ROOT_ITEM_KEY,
    ROOT_TREE_OBJECT_ID, malformed,
};
use crate::{BtrfsError, BtrfsTimestamp, DiskKey, Result};

const ROOT_REFERENCE: u8 = 156;
/// The tree that finds a subvolume by its UUID.
const UUID_TREE: u64 = 9;
const UUID_ITEM: u8 = 251;
/// The type of a directory in a name.
const DIRECTORY_TYPE: u8 = 2;
/// The size of the name of a subvolume in the root tree, without the name.
const REFERENCE_HEADER: usize = 18;

impl Change<'_> {
    /// Checks the place for a new subvolume.
    fn subvolume_target<'p>(&self, subvolume: u64, path: &'p [u8]) -> Result<Target<'p>> {
        let target = self.view().target(subvolume, path)?;
        if target.entry.is_some() {
            return Err(BtrfsError::AlreadyExists);
        }
        check_writable(self.view(), target.parent)?;
        Ok(target)
    }

    /// Gives a subvolume its name, and adds its root item.
    #[inline(never)]
    fn add_subvolume(
        &mut self,
        target: &Target<'_>,
        id: u64,
        key_offset: u64,
        item: &RawRootItem,
    ) -> Result<()> {
        let key = DiskKey {
            object_id: id,
            item_type: ROOT_ITEM_KEY,
            offset: key_offset,
        };
        self.insert(ROOT_TREE_OBJECT_ID, key, ROOT_ITEM_SIZE, |bytes| {
            bytes.copy_from_slice(item.as_bytes());
        })?;
        let (parent, name) = (target.parent, target.name);
        let location = DiskKey::range_end(id, ROOT_ITEM_KEY);
        let index = self.add_entry(parent, name, location, DIRECTORY_TYPE)?;
        self.touch_root(parent.tree)?;
        // A name has at most 255 bytes.
        let length = u16::try_from(name.len()).map_err(|_| BtrfsError::InvalidName)?;
        for (object_id, item_type, offset) in [
            (parent.tree, ROOT_REFERENCE, id),
            (id, ROOT_BACKREF_KEY, parent.tree),
        ] {
            let key = DiskKey {
                object_id,
                item_type,
                offset,
            };
            let size = REFERENCE_HEADER + name.len();
            self.insert(ROOT_TREE_OBJECT_ID, key, size, |bytes| {
                bytes[..8].copy_from_slice(&parent.inode.to_le_bytes());
                bytes[8..16].copy_from_slice(&index.to_le_bytes());
                bytes[16..18].copy_from_slice(&length.to_le_bytes());
                bytes[18..].copy_from_slice(name);
            })?;
        }
        if self.view().read_root(UUID_TREE)?.is_some() {
            let uuid = &item.extension.uuid;
            let key = DiskKey {
                object_id: fsmnt_parser_core::bytes::le_u64(uuid, 0),
                item_type: UUID_ITEM,
                offset: fsmnt_parser_core::bytes::le_u64(uuid, 8),
            };
            self.insert(UUID_TREE, key, 8, |bytes| {
                bytes.copy_from_slice(&id.to_le_bytes());
            })?;
        }
        Ok(())
    }

    #[inline(never)]
    fn create_subvolume(
        &mut self,
        target: &Target<'_>,
        create: &BtrfsCreate,
        uuid: [u8; 16],
    ) -> Result<u64> {
        let id = self.new_inode_number(ROOT_TREE_OBJECT_ID)?;
        let generation = U64::new(self.state.generation);
        let root = self.add_empty_tree(id)?;
        let time = self.time.to_raw();

        let mut inode = RawInodeItem::new_zeroed();
        inode.generation = generation;
        inode.trans_id = generation;
        inode.link_count = U32::new(1);
        inode.user_id = U32::new(create.uid);
        inode.group_id = U32::new(create.gid);
        inode.mode = U32::new(create.mode & 0o7777 | MODE_DIRECTORY);
        inode.accessed = time;
        inode.changed = time;
        inode.modified = time;
        inode.created = time;
        let directory = root_of(id);
        let key = directory.key(INODE_ITEM_KEY, 0);
        self.insert(id, key, INODE_ITEM_SIZE, |bytes| {
            bytes.copy_from_slice(inode.as_bytes());
        })?;
        self.add_name(directory, directory.inode, 0, b"..")?;

        let mut item = try_box_with(RawRootItem::new_zeroed)?;
        item.legacy.inode.generation = U64::new(1);
        item.legacy.inode.size = U64::new(3);
        item.legacy.inode.link_count = U32::new(1);
        item.legacy.inode.allocated_bytes = U64::new(self.geometry().node());
        item.legacy.inode.mode = U32::new(MODE_DIRECTORY | 0o755);
        item.legacy.generation = generation;
        item.legacy.root_directory_id = U64::new(FIRST_FREE_OBJECT_ID);
        item.legacy.logical = U64::new(root);
        item.legacy.references = U32::new(1);
        item.extension.generation = generation;
        item.extension.uuid = uuid;
        item.extension.changed_transaction_id = generation;
        item.extension.created_transaction_id = generation;
        item.extension.changed = time;
        item.extension.created = time;
        self.add_subvolume(target, id, 0, &item)?;
        Ok(id)
    }

    #[inline(never)]
    fn create_snapshot(
        &mut self,
        source: u64,
        target: &Target<'_>,
        is_read_only: bool,
        uuid: [u8; 16],
    ) -> Result<u64> {
        let id = self.new_inode_number(ROOT_TREE_OBJECT_ID)?;
        let generation = self.state.generation;
        let old = self.renew_root(source)?;
        // From now on, each block of the source can have two users.
        let index = self.root_index(source)?;
        self.change_root(index, |root| {
            root.last_snapshot = generation;
            root.is_changed = true;
        })?;
        let logical = self.share_root(&old, id)?;
        self.add_root(Root {
            id,
            key_offset: generation,
            logical,
            generation,
            last_snapshot: generation,
            is_read_only,
            next_inode: None,
            is_changed: true,
            changed: None,
            ..old
        })?;

        let found = self.view().root_item(source)?;
        let found = found.ok_or(BtrfsError::TreeRootNotFound { tree_id: source })?;
        let (key, data) = (found.key(), found.data());
        let mut item = try_box_with(RawRootItem::new_zeroed)?;
        // An old item is shorter, and the rest of it is zero.
        item.as_mut_bytes()
            .get_mut(..data.len())
            .ok_or_else(|| malformed(key))?
            .copy_from_slice(data);
        drop(found);
        let (time, generation) = (self.time.to_raw(), U64::new(generation));
        item.legacy.generation = generation;
        item.legacy.logical = U64::new(logical);
        item.legacy.level = old.level;
        item.legacy.last_snapshot = generation;
        item.legacy.flags = U64::new(if is_read_only { ROOT_FLAG_READ_ONLY } else { 0 });
        item.legacy.references = U32::new(1);
        let parent = item.extension.uuid;
        let changed = item.extension.changed;
        let changed_transaction_id = item.extension.changed_transaction_id;
        item.extension.as_mut_bytes().fill(0);
        item.extension.generation = generation;
        item.extension.uuid = uuid;
        item.extension.parent_uuid = parent;
        item.extension.changed = changed;
        item.extension.changed_transaction_id = changed_transaction_id;
        item.extension.created_transaction_id = generation;
        item.extension.created = time;
        self.add_subvolume(target, id, generation.get(), &item)?;
        Ok(id)
    }
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Creates an empty subvolume at `path`, and returns its number. `uuid` is its
    /// identity, and the caller makes a new one with random bytes.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file).
    pub fn create_subvolume(
        &self,
        path: impl AsRef<[u8]>,
        create: &BtrfsCreate,
        uuid: [u8; 16],
        time: BtrfsTimestamp,
    ) -> Result<u64> {
        let path = path.as_ref();
        let add = |change: &mut Change<'_>| {
            let target = change.subvolume_target(self.subvolume, path)?;
            change.create_subvolume(&target, create, uuid)
        };
        self.run(time, Need::Space, add, |_| {})
    }

    /// Creates a snapshot of the subvolume at `source`, and returns its number. An empty
    /// path is the subvolume of the writer. The snapshot has all changes until now, and
    /// it is on the devices at the end. `uuid` is its identity, and the caller makes a
    /// new one with random bytes.
    ///
    /// The subvolumes below the source are not in the snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotASubvolume`] if `source` is not the root of a subvolume.
    /// See also [`create_file`](Self::create_file) and [`flush`](Self::flush).
    pub fn create_snapshot(
        &self,
        source: impl AsRef<[u8]>,
        path: impl AsRef<[u8]>,
        is_read_only: bool,
        uuid: [u8; 16],
        time: BtrfsTimestamp,
    ) -> Result<u64> {
        let (source, path) = (source.as_ref(), path.as_ref());
        let add = |change: &mut Change<'_>| {
            let source = self.find(change.view(), source)?;
            if source != root_of(source.tree) {
                return Err(BtrfsError::NotASubvolume);
            }
            let target = change.subvolume_target(self.subvolume, path)?;
            change.create_snapshot(source.tree, &target, is_read_only, uuid)
        };
        let id = self.run(time, Need::Space, add, |_| {})?;
        // A write in place that began before can still change data of the snapshot.
        self.wait_for_users();
        // In this transaction, each change of the source copies its blocks again.
        self.flush()?;
        Ok(id)
    }
}
