//! Extended attributes.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u16;
use fsmnt_parser_core::memory::{try_push, try_to_vec};
use zerocopy::IntoBytes;

use super::commit::Need;
use super::directory::entry_header;
use super::extents::FileId;
use super::file::BtrfsHandle;
use super::inode::check_links;
use super::layout::ITEM;
use super::state::{Change, View};
use super::{BtrfsWriter, check_writable};
use crate::io::{ReadAt, WriteAt};
use crate::item::raw::DIR_ITEM_HEADER_SIZE;
use crate::item::{MAX_NAME_LENGTH, malformed, name_hash};
use crate::{BtrfsError, BtrfsTimestamp, DiskKey, Result};

const ATTRIBUTE_ITEM: u8 = 24;
/// The type of an attribute, where a name of a file has the type of the file.
const ATTRIBUTE_TYPE: u8 = 8;

/// An extended attribute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtrfsXattr {
    /// The name with its namespace, for example `user.comment`.
    pub name: Vec<u8>,
    /// The value.
    pub value: Vec<u8>,
}

/// A record in an item: where it begins and ends.
pub(super) struct Record<'b> {
    start: usize,
    end: usize,
    pub(super) name: &'b [u8],
    pub(super) value: &'b [u8],
}

/// Returns the records of an item.
pub(super) fn records(key: DiskKey, item: &[u8]) -> impl Iterator<Item = Result<Record<'_>>> {
    let mut start = 0;
    core::iter::from_fn(move || {
        let rest = item.get(start..).filter(|rest| !rest.is_empty())?;
        let record = parse(rest, start);
        start = record.as_ref().map_or(item.len(), |record| record.end);
        Some(record.ok_or_else(|| malformed(key)))
    })
}

fn parse(rest: &[u8], start: usize) -> Option<Record<'_>> {
    let header = rest.get(..DIR_ITEM_HEADER_SIZE)?;
    let value = usize::from(le_u16(header, 25));
    let name = DIR_ITEM_HEADER_SIZE + usize::from(le_u16(header, 27));
    Some(Record {
        start,
        end: start + name + value,
        name: rest.get(DIR_ITEM_HEADER_SIZE..name)?,
        value: rest.get(name..name + value)?,
    })
}

const fn attribute_key(file: FileId, hash: u64) -> DiskKey {
    file.key(ATTRIBUTE_ITEM, hash)
}

impl View<'_> {
    fn attribute(self, file: FileId, name: &[u8]) -> Result<Option<Vec<u8>>> {
        let root = self.root(file.tree)?;
        let key = attribute_key(file, name_hash(name));
        let Some(found) = self.get(&root, key)? else {
            return Ok(None);
        };
        for record in records(key, found.data()) {
            let record = record?;
            if record.name == name {
                return Ok(Some(try_to_vec(record.value)?));
            }
        }
        Ok(None)
    }

    fn attributes(self, file: FileId) -> Result<Vec<BtrfsXattr>> {
        let root = self.root(file.tree)?;
        let mut all = Vec::new();
        let mut found = self.first_from(&root, attribute_key(file, 0))?;
        while let Some(item) = found {
            let key = item.key();
            if (key.object_id, key.item_type) != (file.inode, ATTRIBUTE_ITEM) {
                break;
            }
            for record in records(key, item.data()) {
                let record = record?;
                let attribute = BtrfsXattr {
                    name: try_to_vec(record.name)?,
                    value: try_to_vec(record.value)?,
                };
                try_push(&mut all, attribute)?;
            }
            found = self.after(&root, item)?;
        }
        Ok(all)
    }
}

impl Change<'_> {
    /// Removes an attribute. Returns whether it was there.
    fn remove_attribute(&mut self, file: FileId, name: &[u8]) -> Result<bool> {
        let key = attribute_key(file, name_hash(name));
        let place = {
            let root = self.view().root(file.tree)?;
            let Some(found) = self.view().get(&root, key)? else {
                return Ok(false);
            };
            let mut place = None;
            for record in records(key, found.data()) {
                let record = record?;
                if record.name == name {
                    place = Some((record.start, record.end));
                    break;
                }
            }
            place
        };
        let Some((start, end)) = place else {
            return Ok(false);
        };
        self.remove_record(file.tree, key, start, end)?;
        Ok(true)
    }

    fn set_attribute(&mut self, file: FileId, name: &[u8], value: &[u8]) -> Result<()> {
        self.remove_attribute(file, name)?;
        let header = entry_header(
            None,
            self.state.generation,
            (name.len(), value.len()),
            ATTRIBUTE_TYPE,
        )?;
        let size = DIR_ITEM_HEADER_SIZE + name.len() + value.len();
        if size + ITEM > self.geometry().leaf_capacity() {
            return Err(BtrfsError::ItemTooLarge);
        }
        let key = attribute_key(file, name_hash(name));
        self.add_record(file.tree, key, size, |bytes| {
            let (start, rest) = bytes.split_at_mut(DIR_ITEM_HEADER_SIZE);
            start.copy_from_slice(header.as_bytes());
            let (name_bytes, value_bytes) = rest.split_at_mut(name.len());
            name_bytes.copy_from_slice(name);
            value_bytes.copy_from_slice(value);
        })
    }
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Reads all extended attributes of an open file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle belongs to another volume, or if the attributes
    /// cannot be read.
    pub fn xattrs(&self, handle: &BtrfsHandle) -> Result<Vec<BtrfsXattr>> {
        let file = self.node(handle)?.file;
        self.metadata.share().view(&self.volume).attributes(file)
    }

    /// Reads one extended attribute, or returns `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// See [`xattrs`](Self::xattrs).
    pub fn xattr(&self, handle: &BtrfsHandle, name: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>> {
        let file = self.node(handle)?.file;
        let metadata = self.metadata.share();
        metadata.view(&self.volume).attribute(file, name.as_ref())
    }

    /// Sets an extended attribute, or removes it if `value` is `None`. The name has its
    /// namespace, for example `user.comment`. `time` becomes the time of the attribute
    /// change.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::InvalidName`] for an empty or long name,
    /// [`BtrfsError::NotFound`] if the attribute to remove does not exist,
    /// [`BtrfsError::ItemTooLarge`] if it does not fit in a block of the tree, and an
    /// error if the file cannot be changed.
    pub fn set_xattr(
        &self,
        handle: &BtrfsHandle,
        name: impl AsRef<[u8]>,
        value: Option<&[u8]>,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let file = self.node(handle)?.file;
        let name = name.as_ref();
        if name.is_empty() || name.len() > MAX_NAME_LENGTH || name.contains(&0) {
            return Err(BtrfsError::InvalidName);
        }
        let set = |change: &mut Change<'_>| {
            check_writable(change.view(), file)?;
            check_links(&change.view().inode(file)?)?;
            match value {
                Some(value) => change.set_attribute(file, name, value)?,
                None if change.remove_attribute(file, name)? => {}
                None => return Err(BtrfsError::NotFound),
            }
            change.touch_root(file.tree)?;
            change.touch(file, false)
        };
        let need = if value.is_some() {
            Need::Space
        } else {
            Need::Release
        };
        self.run(time, need, set, |()| {})
    }
}
