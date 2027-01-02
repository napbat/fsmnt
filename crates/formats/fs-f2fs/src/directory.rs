//! Directory blocks, inline entries and the search for a name.

mod hash;

use alloc::vec::Vec;
use core::ops::ControlFlow;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::try_to_vec;

use crate::casefold::Query;
use crate::inode::F2fsFileType;
use crate::io::ReadAt;
use crate::node::{Addresses, HOLE, RESERVED};
use crate::recovery::{Name, Recovered};
use crate::volume::{F2fs, Scratch};
use crate::{F2fsError, F2fsInode, Result};
use hash::{Buckets, tea_hash};

const ENTRY_SIZE: usize = 11;
/// A name uses one or more slots of this size.
const SLOT_SIZE: usize = 8;
const MAX_NAME: usize = 255;

/// A name in a directory, and the file that it refers to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct F2fsDirEntry {
    inode: u32,
    name: Vec<u8>,
    file_type: F2fsFileType,
    is_encoded: bool,
}

impl F2fsDirEntry {
    /// Returns the inode number of the file.
    #[must_use]
    pub const fn inode(&self) -> u32 {
        self.inode
    }

    /// Returns the name.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// Returns the name without a copy.
    #[must_use]
    pub fn into_name(self) -> Vec<u8> {
        self.name
    }

    /// Returns the kind of the file.
    #[must_use]
    pub const fn file_type(&self) -> F2fsFileType {
        self.file_type
    }

    /// Returns whether the name is encrypted and its key is not registered. The name
    /// is then the one that Linux shows without the key.
    #[must_use]
    pub const fn is_encoded(&self) -> bool {
        self.is_encoded
    }
}

/// A name that a listing gives. It borrows the memory of the listing.
#[derive(Clone, Copy, Debug)]
pub struct F2fsListedName<'b> {
    entry: ShownEntry<'b>,
    next: u64,
}

impl<'b> F2fsListedName<'b> {
    /// Returns the inode number of the file.
    #[must_use]
    pub const fn inode(&self) -> u32 {
        self.entry.inode
    }

    /// Returns the name.
    #[must_use]
    pub const fn name(&self) -> &'b [u8] {
        self.entry.name
    }

    /// Returns the kind of the file.
    #[must_use]
    pub const fn file_type(&self) -> F2fsFileType {
        self.entry.file_type
    }

    /// Returns whether the name is encrypted and its key is not registered.
    #[must_use]
    pub const fn is_encoded(&self) -> bool {
        self.entry.is_encoded
    }

    /// Returns the position after this name.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.next
    }
}

/// An entry as it is on the disk.
#[derive(Clone, Copy)]
pub(crate) struct RawEntry<'b> {
    /// The first slot of the name in its block.
    pub(crate) slot: usize,
    pub(crate) hash: u32,
    pub(crate) inode: u32,
    pub(crate) file_type: F2fsFileType,
    pub(crate) name: &'b [u8],
}

/// An entry with the name for the caller.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ShownEntry<'b> {
    pub(crate) inode: u32,
    pub(crate) file_type: F2fsFileType,
    pub(crate) name: &'b [u8],
    pub(crate) is_encoded: bool,
}

impl ShownEntry<'_> {
    pub(crate) fn to_owned(self) -> Result<F2fsDirEntry> {
        Ok(F2fsDirEntry {
            inode: self.inode,
            name: try_to_vec(self.name)?,
            file_type: self.file_type,
            is_encoded: self.is_encoded,
        })
    }
}

/// The slots in an area for names: one bit, 11 bytes and 8 bytes for each slot.
const fn slot_count(area: usize) -> usize {
    area * 8 / ((ENTRY_SIZE + SLOT_SIZE) * 8 + 1)
}

/// Reads the entries of a directory block, or of the inline area of an inode,
/// without `.` and `..`. Calls `visit` until it returns `false`, and returns the
/// last result.
pub(crate) fn for_each_raw(
    directory: u32,
    area: &[u8],
    mut visit: impl FnMut(RawEntry<'_>) -> Result<bool>,
) -> Result<bool> {
    // A bitmap, unused bytes, the entries and the names.
    let count = slot_count(area.len());
    let names = area.len() - SLOT_SIZE * count;
    let entries = names - ENTRY_SIZE * count;
    let mut slot = 0;
    while slot < count {
        let entry = &area[entries + ENTRY_SIZE * slot..][..ENTRY_SIZE];
        let length = usize::from(le_u16(entry, 8));
        if area[slot / 8] & (1 << (slot % 8)) == 0 || length == 0 {
            slot += 1;
            continue;
        }
        let first = slot;
        let start = names + SLOT_SIZE * slot;
        slot += length.div_ceil(SLOT_SIZE);
        if length > MAX_NAME || slot > count {
            return Err(F2fsError::InvalidDirectoryEntry {
                directory,
                reason: "its name is too long",
            });
        }
        let name = &area[start..start + length];
        if matches!(name, b"." | b"..") {
            continue;
        }
        let entry = RawEntry {
            slot: first,
            hash: le_u32(entry, 0),
            inode: le_u32(entry, 4),
            file_type: F2fsFileType::from_entry(entry[10]),
            name,
        };
        if !visit(entry)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Turns the names of one directory into the ones for the caller.
pub(crate) enum NameView {
    Plain,
    /// The names are encrypted, and there is a key.
    Decrypted {
        cipher: linux_fscrypt::FilenameCipher,
        buffer: Vec<u8>,
    },
    /// The names are encrypted, and there is no key.
    Encoded {
        buffer: Vec<u8>,
    },
}

impl NameView {
    pub(crate) fn show<'b>(&'b mut self, entry: RawEntry<'b>) -> Result<ShownEntry<'b>> {
        let (name, is_encoded) = match self {
            Self::Plain => (entry.name, false),
            Self::Decrypted { cipher, buffer } => {
                cipher.decrypt_name_into(entry.name, buffer)?;
                (buffer.as_slice(), false)
            }
            Self::Encoded { buffer } => {
                *buffer = linux_fscrypt::encode_nokey_name([entry.hash, 0], entry.name)?;
                (buffer.as_slice(), true)
            }
        };
        Ok(ShownEntry {
            inode: entry.inode,
            file_type: entry.file_type,
            name,
            is_encoded,
        })
    }

    const fn is_plain(&self) -> bool {
        matches!(self, Self::Plain)
    }
}

/// The entry of a name that `fsync` wrote.
pub(crate) fn recovered_entry(name: &Name) -> RawEntry<'_> {
    RawEntry {
        slot: 0,
        // An inode has the hash only if its directory needs it.
        hash: name.hash.unwrap_or_else(|| tea_hash(&name.bytes)),
        inode: name.inode,
        file_type: name.file_type,
        name: &name.bytes,
    }
}

impl<R: ReadAt> F2fs<R> {
    /// Reads the inode of a directory.
    pub(crate) fn directory(&self, number: u32) -> Result<F2fsInode> {
        let inode = self.inode(number)?;
        check_directory(&inode)?;
        Ok(inode)
    }

    /// Calls `visit` with each name of a directory.
    pub(crate) fn for_each_entry(
        &self,
        directory: u32,
        mut visit: impl FnMut(ShownEntry<'_>) -> Result<()>,
    ) -> Result<()> {
        self.with_inode(directory, |inode, scratch| {
            check_directory(&inode)?;
            let mut view = self.name_view(&inode, scratch)?;
            self.for_each_shown(&inode, scratch, &mut view, |entry| {
                visit(entry)?;
                Ok(true)
            })
        })
    }

    /// Calls `visit` with each name of a directory until it returns `false`. The
    /// memory must have the block of the inode.
    fn for_each_shown(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        view: &mut NameView,
        mut visit: impl FnMut(ShownEntry<'_>) -> Result<bool>,
    ) -> Result<()> {
        // A recovered name replaces the old one.
        let newer = self.recovered.names(inode.number());
        for name in newer {
            if !visit(view.show(recovered_entry(name))?)? {
                return Ok(());
            }
        }
        self.for_each_area(inode, scratch, 0, |_, area| {
            for_each_raw(inode.number(), area, |entry| {
                if Recovered::has_name(newer, entry.name) {
                    return Ok(true);
                }
                visit(view.show(entry)?)
            })
        })
    }

    /// Lists the names of a directory from a position, without `.` and `..`, until
    /// `visit` breaks. The first position is zero, and each name has the one after it.
    ///
    /// A position stays valid as long as the volume is open. The memory for a listing
    /// does not depend on the number of names.
    ///
    /// # Errors
    ///
    /// As [`read_dir`](Self::read_dir).
    pub fn list_dir(
        &self,
        directory: u32,
        from: u64,
        mut visit: impl FnMut(F2fsListedName<'_>) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>> {
        self.with_inode(directory, |inode, scratch| {
            check_directory(&inode)?;
            let mut view = self.name_view(&inode, scratch)?;
            // The recovered names have the first positions, and then each slot has one.
            let newer = self.recovered.names(directory);
            let mut flow = ControlFlow::Continue(());
            for (name, position) in newer.iter().zip(0_u64..) {
                if position < from {
                    continue;
                }
                let entry = view.show(recovered_entry(name))?;
                flow = visit(F2fsListedName {
                    entry,
                    next: position + 1,
                });
                if flow.is_break() {
                    return Ok(flow);
                }
            }
            let recovered = newer.len() as u64;
            let slots = slot_count(self.superblock().block_bytes()) as u64;
            let from = from.saturating_sub(recovered);
            self.for_each_area(&inode, scratch, from / slots, |index, area| {
                for_each_raw(directory, area, |entry| {
                    let position = index * slots + entry.slot as u64;
                    if position < from || Recovered::has_name(newer, entry.name) {
                        return Ok(true);
                    }
                    flow = visit(F2fsListedName {
                        entry: view.show(entry)?,
                        next: recovered + position + 1,
                    });
                    Ok(flow.is_continue())
                })
            })?;
            Ok(flow)
        })
    }

    /// Calls `visit` with the number and the bytes of each part of a directory, from the
    /// part `first` on, until it returns `false`.
    fn for_each_area(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        first: u64,
        mut visit: impl FnMut(u64, &[u8]) -> Result<bool>,
    ) -> Result<()> {
        if inode.has_inline_entries() {
            if first == 0 {
                let area = inode.inline_data(scratch.inode.len());
                visit(0, &scratch.inode[area])?;
            }
            return Ok(());
        }
        let Scratch {
            nodes,
            inode: inode_block,
            block,
        } = scratch;
        let blocks = inode
            .size()
            .div_ceil(u64::from(self.superblock().block_size()));
        let mut limit = self.block_limit();
        let mut index = first;
        while index < blocks {
            let address = match self.addresses(inode, inode_block, index, nodes)? {
                Addresses::Hole(length) => {
                    index = index.saturating_add(length);
                    continue;
                }
                Addresses::Blocks(addresses) => u32::from_le_bytes(addresses[0]),
            };
            index += 1;
            if matches!(address, HOLE | RESERVED) {
                continue;
            }
            limit = limit.checked_sub(1).ok_or(F2fsError::InvalidInode {
                inode: inode.number(),
                reason: "the directory has more blocks than the volume",
            })?;
            self.check_main_block(address)?;
            self.devices.read(address, 0, block)?;
            if !visit(index - 1, block)? {
                break;
            }
        }
        Ok(())
    }

    /// The number of blocks that all directories together can have. It limits the
    /// work for a damaged volume whose directories have the same blocks.
    pub(crate) fn block_limit(&self) -> u64 {
        let superblock = self.superblock();
        let main = superblock.main_end() - superblock.main_blkaddr;
        u64::from(main).min(self.devices.blocks())
    }

    /// Finds a name in a directory.
    ///
    /// A casefolded directory ignores the case of the name. In an encrypted
    /// directory, the name is in plaintext if its key is registered, and else in the
    /// form that [`read_dir`](Self::read_dir) gives.
    ///
    /// # Errors
    ///
    /// Returns [`F2fsError::NotFound`] if the directory has no such name, or an error
    /// if the inode is not a directory or is damaged, if the source fails, or if an
    /// allocation fails.
    pub fn lookup(&self, directory: u32, name: &[u8]) -> Result<F2fsDirEntry> {
        self.with_inode(directory, |inode, scratch| {
            check_directory(&inode)?;
            let mut view = self.name_view(&inode, scratch)?;
            let is_casefolded = inode.is_casefolded() && !view.is_encoded();
            let query = Query::new(name, is_casefolded)?;
            if inode.has_inline_entries() || !self.recovered.names(directory).is_empty() {
                return self.search(&inode, scratch, &mut view, &query);
            }
            let Some(hash) = self.name_hash(&inode, scratch, &view, &query)? else {
                return self.search(&inode, scratch, &mut view, &query);
            };
            match self.search_buckets(&inode, scratch, &mut view, (&query, hash)) {
                // Linux can have used other tables for the case of letters.
                Err(F2fsError::NotFound) if is_casefolded => {
                    self.search(&inode, scratch, &mut view, &query)
                }
                result => result,
            }
        })
    }

    /// Returns the hash of a name, if it is possible to compute it.
    fn name_hash(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        view: &NameView,
        query: &Query<'_>,
    ) -> Result<Option<u32>> {
        let Some(name) = query.hashed() else {
            return Ok(None);
        };
        if view.is_plain() {
            return Ok(Some(tea_hash(name)));
        }
        // The hash covers the encrypted name, or the plaintext with a secret key.
        if inode.is_casefolded() && !view.is_encoded() {
            return self.secret_name_hash(inode, scratch, name);
        }
        Ok(None)
    }

    /// Compares a name with all names of a directory.
    fn search(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        view: &mut NameView,
        query: &Query<'_>,
    ) -> Result<F2fsDirEntry> {
        let mut found = Err(F2fsError::NotFound);
        self.for_each_shown(inode, scratch, view, |entry| {
            if !query.matches(entry.name) {
                return Ok(true);
            }
            found = entry.to_owned();
            Ok(false)
        })?;
        found
    }

    /// Compares a name with the names that can have its hash.
    fn search_buckets(
        &self,
        inode: &F2fsInode,
        scratch: &mut Scratch,
        view: &mut NameView,
        (query, hash): (&Query<'_>, u32),
    ) -> Result<F2fsDirEntry> {
        let Scratch {
            nodes,
            inode: inode_block,
            block,
        } = scratch;
        let blocks = inode
            .size()
            .div_ceil(u64::from(self.superblock().block_size()));
        let mut found = Err(F2fsError::NotFound);
        for bucket in Buckets::new(hash, inode.directory_level, inode.directory_depth) {
            for index in bucket {
                // A directory has no more blocks at a deeper level either.
                if index >= blocks {
                    return found;
                }
                let address = match self.addresses(inode, inode_block, index, nodes)? {
                    Addresses::Hole(_) => continue,
                    Addresses::Blocks(addresses) => u32::from_le_bytes(addresses[0]),
                };
                if matches!(address, HOLE | RESERVED) {
                    continue;
                }
                self.check_main_block(address)?;
                self.devices.read(address, 0, block)?;
                let goes_on = for_each_raw(inode.number(), block, |entry| {
                    if entry.hash != hash {
                        return Ok(true);
                    }
                    let shown = view.show(entry)?;
                    if !query.matches(shown.name) {
                        return Ok(true);
                    }
                    found = shown.to_owned();
                    Ok(false)
                })?;
                if !goes_on {
                    return found;
                }
            }
        }
        found
    }

    /// Returns how to show the names of a directory. The memory must have the block
    /// of its inode.
    pub(crate) fn name_view(&self, inode: &F2fsInode, scratch: &mut Scratch) -> Result<NameView> {
        if !inode.is_encrypted() {
            return Ok(NameView::Plain);
        }
        self.encrypted_name_view(inode, scratch)
    }
}

impl NameView {
    const fn is_encoded(&self) -> bool {
        matches!(self, Self::Encoded { .. })
    }
}

pub(crate) fn check_directory(inode: &F2fsInode) -> Result<()> {
    if inode.file_type() == F2fsFileType::Directory {
        return Ok(());
    }
    Err(F2fsError::NotADirectory(inode.number()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_that_leaves_the_block_is_an_error() {
        let mut block = [0_u8; 4096];
        let entries = 4096 - 214 * 19;
        block[26] = 1 << 5;
        let entry = entries + 213 * 11;
        block[entry + 8] = 8;
        for_each_raw(3, &block, |entry| {
            assert_eq!(entry.name.len(), 8);
            Ok(true)
        })
        .expect("the last slot");
        block[entry + 8] = 9;
        assert!(for_each_raw(3, &block, |_| Ok(true)).is_err());
    }
}
