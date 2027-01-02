//! Inodes, and the names that they know.

use fsmnt_parser_core::bytes::{le_u16, le_u64};
use fsmnt_parser_core::crc32c_update;
use zerocopy::{FromBytes, FromZeros, IntoBytes, U32, U64};

use super::extents::FileId;
use super::state::{Change, Root, View};
use crate::item::raw::{INODE_ITEM_SIZE, RawInodeItem};
use crate::item::{INODE_ITEM_KEY, INODE_NO_DATA_SUM, malformed};
use crate::{BtrfsError, BtrfsFileType, BtrfsInode, BtrfsTimestamp, DiskKey, Result};

const INODE_REFERENCE: u8 = 12;
const EXTENDED_REFERENCE: u8 = 13;
const ORPHAN_ITEM: u8 = 48;
/// The object of the inodes that have no name any more.
const ORPHAN_OBJECT: u64 = u64::MAX - 4;

/// The sizes of a name in its item, without the name.
const NAME_HEADER: usize = 10;
const EXTENDED_HEADER: usize = 18;

/// The largest number of names of a file, as in Linux.
const MOST_LINKS: u32 = 65_535;

/// The flags of an inode.
pub(super) mod flags {
    pub(crate) const NO_DATA_SUM: u64 = super::INODE_NO_DATA_SUM;
    pub(crate) const NO_DATA_COW: u64 = 1 << 1;
    pub(crate) const NO_COMPRESS: u64 = 1 << 3;
    pub(crate) const PREALLOCATED: u64 = 1 << 4;
    pub(crate) const IMMUTABLE: u64 = 1 << 6;
    pub(crate) const APPEND: u64 = 1 << 7;
    pub(crate) const COMPRESS: u64 = 1 << 11;
    /// The data has a signature.
    pub(crate) const VERITY: u64 = 1 << 32;
}

pub(super) const MODE_TYPE: u32 = 0o170_000;
pub(super) const MODE_DIRECTORY: u32 = 0o040_000;
pub(super) const MODE_FILE: u32 = 0o100_000;
pub(super) const MODE_LINK: u32 = 0o120_000;

/// The attributes of a new file, directory or symbolic link.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BtrfsCreate {
    /// The permissions. The writer adds the kind, and ignores it here.
    pub mode: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
}

/// The type of a name in a directory.
pub(super) fn entry_type(mode: u32) -> u8 {
    match mode & MODE_TYPE {
        MODE_FILE => 1,
        MODE_DIRECTORY => 2,
        0o020_000 => 3,
        0o060_000 => 4,
        0o010_000 => 5,
        0o140_000 => 6,
        MODE_LINK => 7,
        _ => 0,
    }
}

impl View<'_> {
    /// Reads an inode. It has values that the reader of this crate also accepts.
    #[inline(never)]
    pub(super) fn raw_inode(self, root: &Root, inode: u64) -> Result<RawInodeItem> {
        let key = DiskKey::range_start(inode, INODE_ITEM_KEY);
        let found = self.get(root, key)?.ok_or(BtrfsError::NotFound)?;
        BtrfsInode::parse(key, found.data(), self.state.generation)?;
        RawInodeItem::read_from_bytes(found.data()).map_err(|_| malformed(key))
    }

    pub(super) fn inode(self, file: FileId) -> Result<RawInodeItem> {
        let root = self.root(file.tree)?;
        self.raw_inode(&root, file.inode)
    }
}

pub(super) const fn is_directory(raw: &RawInodeItem) -> bool {
    raw.mode.get() & MODE_TYPE == MODE_DIRECTORY
}

pub(super) fn check_directory(raw: &RawInodeItem) -> Result<()> {
    if is_directory(raw) {
        Ok(())
    } else {
        Err(BtrfsError::NotADirectory)
    }
}

/// Checks that the names of an inode can change.
pub(super) fn check_links(raw: &RawInodeItem) -> Result<()> {
    if raw.flags.get() & (flags::IMMUTABLE | flags::APPEND) != 0 {
        return Err(BtrfsError::ReadOnlyInode {
            reason: "it is immutable",
        });
    }
    Ok(())
}

/// A name in the item of an inode: where it begins and ends, and its index.
struct Name {
    start: usize,
    end: usize,
    index: u64,
}

/// Finds a name in an item with one name after the other.
fn find_name(key: DiskKey, item: &[u8], parent: u64, name: &[u8]) -> Result<Option<Name>> {
    let header = if key.item_type == INODE_REFERENCE {
        NAME_HEADER
    } else {
        EXTENDED_HEADER
    };
    let mut start = 0;
    while start < item.len() {
        let rest = &item[start..];
        if rest.len() < header {
            return Err(malformed(key));
        }
        let end = header + usize::from(le_u16(rest, header - 2));
        let Some(found) = rest.get(header..end) else {
            return Err(malformed(key));
        };
        let is_parent = key.item_type == INODE_REFERENCE || le_u64(rest, 0) == parent;
        if is_parent && found == name {
            return Ok(Some(Name {
                start,
                end: start + end,
                index: le_u64(rest, header - 10),
            }));
        }
        start += end;
    }
    Ok(None)
}

fn store_name(bytes: &mut [u8], parent: Option<u64>, index: u64, name: &[u8]) {
    let (header, name_bytes) = bytes.split_at_mut(bytes.len() - name.len());
    name_bytes.copy_from_slice(name);
    let (header, length) = header.split_at_mut(header.len() - 2);
    // A name has at most 255 bytes.
    let short = u16::try_from(name.len()).unwrap_or(u16::MAX);
    length.copy_from_slice(&short.to_le_bytes());
    if let Some(parent) = parent {
        header[..8].copy_from_slice(&parent.to_le_bytes());
    }
    let at = header.len() - 8;
    header[at..].copy_from_slice(&index.to_le_bytes());
}

fn extended_key(file: FileId, parent: u64, name: &[u8]) -> DiskKey {
    // Only the low half of the number is part of the hash.
    let [a, b, c, d, ..] = parent.to_le_bytes();
    let seed = u32::from_le_bytes([a, b, c, d]);
    file.key(EXTENDED_REFERENCE, crc32c_update(seed, name).into())
}

impl Change<'_> {
    /// Changes an inode, and notes that this transaction did it.
    pub(super) fn edit_inode(
        &mut self,
        file: FileId,
        edit: impl FnOnce(&mut RawInodeItem),
    ) -> Result<()> {
        let generation = self.state.generation;
        let key = file.key(INODE_ITEM_KEY, 0);
        self.edit(file.tree, key, |bytes| {
            let raw = RawInodeItem::mut_from_bytes(bytes).map_err(|_| malformed(key))?;
            raw.trans_id = U64::new(generation);
            raw.sequence = U64::new(raw.sequence.get().wrapping_add(1));
            edit(raw);
            Ok(())
        })?
    }

    /// Sets the time of the last change of an inode, and of its content with `content`.
    pub(super) fn touch(&mut self, file: FileId, content: bool) -> Result<()> {
        let time = self.time.to_raw();
        self.edit_inode(file, |raw| {
            raw.changed = time;
            if content {
                raw.modified = time;
            }
        })
    }

    /// Makes an inode with one name. Returns its number.
    pub(super) fn add_inode(
        &mut self,
        tree: u64,
        parent: &RawInodeItem,
        create: &BtrfsCreate,
        kind: u32,
    ) -> Result<FileId> {
        let inode = self.new_inode_number(tree)?;
        let file = FileId { tree, inode };
        let generation = U64::new(self.state.generation);
        let time = self.time.to_raw();
        let mut raw = RawInodeItem::new_zeroed();
        raw.generation = generation;
        raw.trans_id = generation;
        raw.link_count = U32::new(1);
        raw.user_id = U32::new(create.uid);
        raw.group_id = U32::new(create.gid);
        raw.mode = U32::new(create.mode & 0o7777 | kind);
        raw.flags = U64::new(inherited_flags(parent.flags.get(), kind));
        raw.accessed = time;
        raw.changed = time;
        raw.modified = time;
        raw.created = time;
        let key = file.key(INODE_ITEM_KEY, 0);
        self.insert(tree, key, INODE_ITEM_SIZE, |bytes| {
            bytes.copy_from_slice(raw.as_bytes());
        })?;
        Ok(file)
    }

    /// Tells an inode one of its names, and the index of the name in its directory.
    #[inline(never)]
    pub(super) fn add_name(
        &mut self,
        file: FileId,
        parent: u64,
        index: u64,
        name: &[u8],
    ) -> Result<()> {
        let key = file.key(INODE_REFERENCE, parent);
        let size = NAME_HEADER + name.len();
        let largest = self.geometry().leaf_capacity() - super::layout::ITEM;
        let old = self.item_size(file.tree, key)?;
        match old {
            None => {
                return self.insert(file.tree, key, size, |bytes| {
                    store_name(bytes, None, index, name);
                });
            }
            Some(old) if old + size <= largest => {
                return self.resize(file.tree, key, old + size, |bytes| {
                    store_name(&mut bytes[old..], None, index, name);
                });
            }
            Some(_) if !self.geometry().extended_references => {
                return Err(BtrfsError::TooManyLinks);
            }
            Some(_) => {}
        }
        let key = extended_key(file, parent, name);
        let size = EXTENDED_HEADER + name.len();
        match self.item_size(file.tree, key)? {
            None => self.insert(file.tree, key, size, |bytes| {
                store_name(bytes, Some(parent), index, name);
            }),
            Some(old) if old + size <= largest => {
                self.resize(file.tree, key, old + size, |bytes| {
                    store_name(&mut bytes[old..], Some(parent), index, name);
                })
            }
            Some(_) => Err(BtrfsError::TooManyLinks),
        }
    }

    /// The size of an item, or `None` if there is no such item.
    pub(super) fn item_size(&mut self, tree: u64, key: DiskKey) -> Result<Option<usize>> {
        let root = self.view().root(tree)?;
        Ok(self.view().get(&root, key)?.map(|found| found.data().len()))
    }

    /// Removes a name from an inode. Returns the index of the name in its directory.
    #[inline(never)]
    pub(super) fn remove_name(&mut self, file: FileId, parent: u64, name: &[u8]) -> Result<u64> {
        let keys = [
            file.key(INODE_REFERENCE, parent),
            extended_key(file, parent, name),
        ];
        for key in keys {
            let root = self.view().root(file.tree)?;
            let Some(found) = self.view().get(&root, key)? else {
                continue;
            };
            let size = found.data().len();
            let Some(place) = find_name(key, found.data(), parent, name)? else {
                continue;
            };
            drop(found);
            let length = place.end - place.start;
            if length == size {
                self.remove(file.tree, key)?;
            } else {
                self.edit(file.tree, key, |bytes| {
                    bytes.copy_within(place.end.., place.start);
                })?;
                self.resize(file.tree, key, size - length, |_| {})?;
            }
            return Ok(place.index);
        }
        Err(malformed(keys[0]))
    }

    /// Counts one more name.
    pub(super) fn add_link(&mut self, file: FileId, raw: &RawInodeItem) -> Result<()> {
        let count = raw.link_count.get();
        if count >= MOST_LINKS {
            return Err(BtrfsError::TooManyLinks);
        }
        let time = self.time.to_raw();
        self.edit_inode(file, |raw| {
            raw.link_count = U32::new(count + 1);
            raw.changed = time;
        })
    }

    /// Notes that an inode has no name, so that the next system frees it after a crash.
    #[inline(never)]
    pub(super) fn add_orphan(&mut self, file: FileId) -> Result<()> {
        self.insert(file.tree, orphan_key(file.inode), 0, |_| {})
    }

    #[inline(never)]
    pub(super) fn remove_orphan(&mut self, file: FileId) -> Result<()> {
        let key = orphan_key(file.inode);
        if self.item_size(file.tree, key)?.is_some() {
            self.remove(file.tree, key)?;
        }
        Ok(())
    }

    /// Removes all items of an inode. Its extents are gone already.
    pub(super) fn remove_inode(&mut self, file: FileId) -> Result<()> {
        loop {
            let root = self.view().root(file.tree)?;
            let first = self.view().first_from(&root, file.key(0, 0))?;
            let Some(key) = first.map(|found| found.key()) else {
                break;
            };
            if key.object_id != file.inode {
                break;
            }
            self.remove(file.tree, key)?;
        }
        self.remove_orphan(file)
    }
}

const fn orphan_key(inode: u64) -> DiskKey {
    DiskKey {
        object_id: ORPHAN_OBJECT,
        item_type: ORPHAN_ITEM,
        offset: inode,
    }
}

impl View<'_> {
    /// Calls `visit` with the inodes of a subvolume that have no name.
    pub(super) fn visit_orphans(
        self,
        tree: u64,
        visit: &mut dyn FnMut(FileId) -> Result<()>,
    ) -> Result<()> {
        let root = self.root(tree)?;
        let mut found = self.first_from(&root, orphan_key(0))?;
        while let Some(item) = found {
            let key = item.key();
            if (key.object_id, key.item_type) != (ORPHAN_OBJECT, ORPHAN_ITEM) {
                break;
            }
            let inode = key.offset;
            visit(FileId { tree, inode })?;
            found = self.after(&root, item)?;
        }
        Ok(())
    }
}

/// The flags that a new inode gets from its directory.
fn inherited_flags(parent: u64, kind: u32) -> u64 {
    let mut flags = parent & (flags::COMPRESS | flags::NO_COMPRESS);
    if parent & flags::NO_DATA_COW != 0 {
        flags |= flags::NO_DATA_COW;
        if kind == MODE_FILE {
            flags |= flags::NO_DATA_SUM;
        }
    }
    flags
}

/// The changes for [`BtrfsWriter::set_attributes`](super::BtrfsWriter::set_attributes).
/// `None` keeps a value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BtrfsAttributeChange {
    /// The permissions. The kind of the file stays.
    pub mode: Option<u32>,
    /// The owner.
    pub uid: Option<u32>,
    /// The group.
    pub gid: Option<u32>,
    /// The time of the last read.
    pub accessed: Option<BtrfsTimestamp>,
    /// The time of the last change of the content.
    pub modified: Option<BtrfsTimestamp>,
    /// The time of the creation.
    pub created: Option<BtrfsTimestamp>,
}

impl BtrfsAttributeChange {
    pub(super) fn apply(&self, raw: &mut RawInodeItem) {
        if let Some(mode) = self.mode {
            raw.mode = U32::new(raw.mode.get() & MODE_TYPE | mode & 0o7777);
        }
        if let Some(uid) = self.uid {
            raw.user_id = U32::new(uid);
        }
        if let Some(gid) = self.gid {
            raw.group_id = U32::new(gid);
        }
        if let Some(time) = self.accessed {
            raw.accessed = time.to_raw();
        }
        if let Some(time) = self.modified {
            raw.modified = time.to_raw();
        }
        if let Some(time) = self.created {
            raw.created = time.to_raw();
        }
    }
}

/// The type of a file from its mode.
pub(super) fn file_type(raw: &RawInodeItem) -> BtrfsFileType {
    BtrfsFileType::from_dir_type(entry_type(raw.mode.get())).unwrap_or(BtrfsFileType::Unknown)
}
