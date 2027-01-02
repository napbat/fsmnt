//! The names in directories.
//!
//! Each name has two items: one with the hash of the name, for a search, and one with
//! its index, for a list. Names with the same hash share the first item.

use zerocopy::{IntoBytes, U16, U64};

use super::extents::FileId;
use super::layout::ITEM;
use super::state::{Change, Root, View};
use crate::item::raw::{DIR_ITEM_HEADER_SIZE, RawDirectoryItemHeader};
use crate::item::{
    DIR_INDEX_KEY, DIR_ITEM_KEY, DirectoryLookup, FIRST_FREE_OBJECT_ID, INODE_ITEM_KEY,
    MAX_NAME_LENGTH, ROOT_ITEM_KEY, ROOT_TREE_OBJECT_ID, find_directory_entry, malformed,
    name_hash, parse_directory_entry,
};
use crate::{BtrfsError, DiskKey, Result};

/// The first index of a name.
const FIRST_INDEX: u64 = 2;
/// The item that gives a subvolume its name.
const ROOT_REFERENCE: u8 = 156;

/// What a name leads to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Entry {
    pub(super) file: FileId,
    /// Whether it is the root of another subvolume.
    pub(super) is_subvolume: bool,
}

pub(super) fn check_name(name: &[u8]) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_LENGTH
        || name == b"."
        || name == b".."
        || name.iter().any(|&byte| byte == 0 || byte == b'/')
    {
        return Err(BtrfsError::InvalidName);
    }
    Ok(())
}

/// The bytes of a directory entry, or of an extended attribute, before the name.
pub(super) fn entry_header(
    location: Option<DiskKey>,
    generation: u64,
    lengths: (usize, usize),
    kind: u8,
) -> Result<RawDirectoryItemHeader> {
    let short = |length: usize| u16::try_from(length).map_err(|_| BtrfsError::ItemTooLarge);
    Ok(RawDirectoryItemHeader {
        location: location.unwrap_or(DiskKey::range_start(0, 0)).into(),
        transaction_id: U64::new(generation),
        data_length: U16::new(short(lengths.1)?),
        name_length: U16::new(short(lengths.0)?),
        file_type: kind,
    })
}

impl View<'_> {
    /// Finds a name in a directory.
    #[inline(never)]
    pub(super) fn lookup(self, directory: FileId, name: &[u8]) -> Result<Option<Entry>> {
        let root = self.root(directory.tree)?;
        let key = directory.key(DIR_ITEM_KEY, name_hash(name));
        let Some(found) = self.get(&root, key)? else {
            return Ok(None);
        };
        let Some(DirectoryLookup { location, .. }) = find_directory_entry(key, found.data(), name)?
        else {
            return Ok(None);
        };
        match location.item_type {
            INODE_ITEM_KEY => Ok(Some(Entry {
                file: FileId {
                    tree: directory.tree,
                    inode: location.object_id,
                },
                is_subvolume: false,
            })),
            ROOT_ITEM_KEY if self.has_subvolume(directory, name, location.object_id)? => {
                Ok(Some(Entry {
                    file: FileId {
                        tree: location.object_id,
                        inode: FIRST_FREE_OBJECT_ID,
                    },
                    is_subvolume: true,
                }))
            }
            // In a snapshot, the name of a subvolume of the source leads nowhere.
            ROOT_ITEM_KEY => Err(BtrfsError::SubvolumeOfSnapshotSource),
            _ => Err(malformed(key)),
        }
    }

    /// Whether the root tree also has a name of a subvolume at this place.
    fn has_subvolume(self, directory: FileId, name: &[u8], child: u64) -> Result<bool> {
        let root = self.main_root(ROOT_TREE_OBJECT_ID)?;
        let key = DiskKey {
            object_id: directory.tree,
            item_type: ROOT_REFERENCE,
            offset: child,
        };
        let found = self.get(root, key)?;
        Ok(found.is_some_and(|found| {
            found.data().get(..8) == Some(&directory.inode.to_le_bytes())
                && found.data().get(18..) == Some(name)
        }))
    }

    /// Returns the next index for a name.
    #[inline(never)]
    fn next_index(self, root: &Root, directory: FileId) -> Result<u64> {
        let last = self.last_to(root, directory.key(DIR_INDEX_KEY, u64::MAX))?;
        let last = last
            .map(|found| found.key())
            .filter(|key| (key.object_id, key.item_type) == (directory.inode, DIR_INDEX_KEY));
        match last {
            Some(key) => key.offset.checked_add(1).ok_or_else(|| malformed(key)),
            None => Ok(FIRST_INDEX),
        }
    }

    pub(super) fn is_empty_directory(self, directory: FileId) -> Result<bool> {
        let root = self.root(directory.tree)?;
        let first = self.first_from(&root, directory.key(DIR_INDEX_KEY, 0))?;
        Ok(first.is_none_or(|found| {
            (found.key().object_id, found.key().item_type) != (directory.inode, DIR_INDEX_KEY)
        }))
    }
}

impl View<'_> {
    /// Returns the start and the end of an entry in an item for a hash.
    #[inline(never)]
    fn entry_range(self, tree: u64, key: DiskKey, name: &[u8]) -> Result<(usize, usize)> {
        let root = self.root(tree)?;
        let found = self.get(&root, key)?.ok_or_else(|| malformed(key))?;
        let mut start = 0;
        while start < found.data().len() {
            let (entry, next) = parse_directory_entry(key, found.data(), start)?;
            if entry.name == name {
                return Ok((start, next));
            }
            start = next;
        }
        Err(malformed(key))
    }
}

impl Change<'_> {
    /// Adds a name that the directory does not have. Returns its index.
    #[inline(never)]
    pub(super) fn add_entry(
        &mut self,
        directory: FileId,
        name: &[u8],
        location: DiskKey,
        kind: u8,
    ) -> Result<u64> {
        let root = self.view().root(directory.tree)?;
        let index = self.view().next_index(&root, directory)?;
        let header = entry_header(Some(location), self.state.generation, (name.len(), 0), kind)?;
        let size = DIR_ITEM_HEADER_SIZE + name.len();
        let store = |bytes: &mut [u8]| {
            bytes[..DIR_ITEM_HEADER_SIZE].copy_from_slice(header.as_bytes());
            bytes[DIR_ITEM_HEADER_SIZE..].copy_from_slice(name);
        };
        let key = directory.key(DIR_ITEM_KEY, name_hash(name));
        self.add_record(directory.tree, key, size, store)?;
        let key = directory.key(DIR_INDEX_KEY, index);
        self.insert(directory.tree, key, size, store)?;
        self.change_directory_size(directory, name.len() as u64 * 2, true)?;
        Ok(index)
    }

    /// Adds a record to an item that records with the same hash share.
    #[inline(never)]
    pub(super) fn add_record(
        &mut self,
        tree: u64,
        key: DiskKey,
        size: usize,
        store: impl FnOnce(&mut [u8]),
    ) -> Result<()> {
        match self.item_size(tree, key)? {
            None => self.insert(tree, key, size, store),
            Some(old) if old + size + ITEM <= self.geometry().leaf_capacity() => {
                self.resize(tree, key, old + size, |bytes| store(&mut bytes[old..]))
            }
            Some(_) => Err(BtrfsError::ItemTooLarge),
        }
    }

    /// Removes the bytes from `start` to `end` from such an item.
    pub(super) fn remove_record(
        &mut self,
        tree: u64,
        key: DiskKey,
        start: usize,
        end: usize,
    ) -> Result<()> {
        let size = self.item_size(tree, key)?.ok_or_else(|| malformed(key))?;
        if end - start == size {
            return self.remove(tree, key);
        }
        self.edit(tree, key, |bytes| bytes.copy_within(end.., start))?;
        self.resize(tree, key, size - (end - start), |_| {})
    }

    /// Removes a name with its index.
    #[inline(never)]
    pub(super) fn remove_entry(
        &mut self,
        directory: FileId,
        name: &[u8],
        index: u64,
    ) -> Result<()> {
        let key = directory.key(DIR_ITEM_KEY, name_hash(name));
        let (start, end) = self.view().entry_range(directory.tree, key, name)?;
        self.remove_record(directory.tree, key, start, end)?;
        self.remove(directory.tree, directory.key(DIR_INDEX_KEY, index))?;
        self.change_directory_size(directory, name.len() as u64 * 2, false)
    }

    /// The size of a directory is the sum of the lengths of its names, two times.
    #[inline(never)]
    fn change_directory_size(&mut self, directory: FileId, by: u64, adds: bool) -> Result<()> {
        let time = self.time.to_raw();
        self.edit_inode(directory, |raw| {
            let old = raw.size.get();
            raw.size = U64::new(if adds {
                old.saturating_add(by)
            } else {
                old.saturating_sub(by)
            });
            raw.changed = time;
            raw.modified = time;
        })
    }
}
