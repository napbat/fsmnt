//! Changes to extended attributes and access control lists.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;

use super::ExtWriter;
use super::change::Change;
use super::file::ExtHandle;
use super::inline::attributes;
use super::inode::{TYPE_DIRECTORY, TYPE_MASK, TYPE_SYMLINK, set_mode};
use super::metadata::View;
use super::tree::check_links;
use crate::checksum::{ChecksumState, verify_xattr_block};
use crate::error::{ExtError, Result};
use crate::feature_flags::CompatFeatures;
use crate::io::{Read, Seek, Write};
use crate::orphan::mutator::{AllocationKind, AllocationRun};
use crate::posix_acl::{self, PosixAclEntry};
use crate::time::ExtTimestamp;
use crate::xattr::edit::{
    ACL_ACCESS, ACL_DEFAULT, Attribute, AttributeName, new_block, read_block_list, read_inode_list,
    write_inode_list,
};

/// Whether [`ExtWriter::set_xattr`] can make an attribute or replace one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExtXattrWrite {
    /// Both.
    #[default]
    CreateOrReplace,
    /// It makes a new one.
    Create,
    /// It replaces one that exists.
    Replace,
}

impl ExtWriter {
    /// Stores an extended attribute of an open file or directory. Returns `false`,
    /// without a change, if `write` does not permit it.
    ///
    /// `name` has its class, such as `user.comment`. The classes are `user`,
    /// `trusted` and `security`. The value of `system.posix_acl_access` and
    /// `system.posix_acl_default` has the format of Linux programs. An access
    /// control list also changes the mode, as in Linux, and one that says no more
    /// than the mode is not stored.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::InvalidAttribute`] for another name or an invalid access
    /// control list, [`ExtError::AttributeTooLarge`] if all attributes of the file
    /// do not fit in its inode and one block, [`ExtError::ReadOnlyInode`] for an
    /// immutable file or an attribute with an inode of its own, and an error if
    /// the handle belongs to another volume or if a write fails.
    pub fn set_xattr<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        name: &[u8],
        value: &[u8],
        write: ExtXattrWrite,
        time: ExtTimestamp,
    ) -> Result<bool> {
        let number = self.node(handle)?.inode;
        let name = AttributeName::parse(name)?;
        let list = match name {
            ACL_ACCESS | ACL_DEFAULT => Some(posix_acl::from_linux(value)?),
            _ => None,
        };
        let set = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            check_links(&change.inode(view, number)?)?;
            if let Some(list) = &list {
                change.set_acl(view, number, name, list)?;
            } else {
                let allowed = match write {
                    ExtXattrWrite::CreateOrReplace => true,
                    ExtXattrWrite::Create => !change.has_attribute(view, number, name)?,
                    ExtXattrWrite::Replace => change.has_attribute(view, number, name)?,
                };
                if !allowed {
                    return Ok(false);
                }
                change.store_attribute(view, number, name, Some(value))?;
            }
            change.touch(view, number, false)?;
            Ok(true)
        };
        self.run(fs, time, set, |_, _| {})
    }

    /// Removes an extended attribute of an open file or directory. Returns
    /// `false` if it does not exist.
    ///
    /// # Errors
    ///
    /// See [`set_xattr`](Self::set_xattr).
    pub fn remove_xattr<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        name: &[u8],
        time: ExtTimestamp,
    ) -> Result<bool> {
        let number = self.node(handle)?.inode;
        let name = AttributeName::parse(name)?;
        let remove = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            check_links(&change.inode(view, number)?)?;
            if !change.has_attribute(view, number, name)? {
                return Ok(false);
            }
            change.store_attribute(view, number, name, None)?;
            change.touch(view, number, false)?;
            Ok(true)
        };
        self.run(fs, time, remove, |_, _| {})
    }
}

/// The attributes of an inode.
struct Lists {
    /// The ones in the inode, or `None` if it has no space for any.
    inode: Option<Vec<Attribute>>,
    block: Vec<Attribute>,
    /// The number of the block, or zero.
    place: u64,
}

fn take(list: &mut Vec<Attribute>, name: AttributeName<'_>) -> Option<(usize, Attribute)> {
    let index = list.iter().position(|attribute| attribute.has_name(name))?;
    Some((index, list.remove(index)))
}

impl Change<'_> {
    fn read_attributes<T: Read + Seek>(&self, fs: &mut T, number: u32) -> Result<Lists> {
        let bytes = self.mutator.current_inode_bytes(fs, number)?;
        let area = &bytes[attributes(&bytes)..];
        let inode = if area.len() < 8 {
            None
        } else {
            Some(read_inode_list(area, number)?)
        };
        let place = self.inode(fs, number)?.xattr_block_number();
        let block = if place == 0 {
            Vec::new()
        } else {
            read_block_list(&self.read_attribute_block(fs, number, place)?, number)?
        };
        Ok(Lists {
            inode,
            block,
            place,
        })
    }

    /// Reads an attribute block, and checks that it is one.
    pub(super) fn read_attribute_block<T: Read + Seek>(
        &self,
        fs: &mut T,
        number: u32,
        place: u64,
    ) -> Result<Vec<u8>> {
        self.check_blocks(place, 1)?;
        let bytes = self.read_block(fs, place)?;
        let seed = self.ext.checksum_seed();
        // A block that this change made has no checksum yet.
        if seed.is_some_and(|seed| {
            verify_xattr_block(seed, place, &bytes) == ChecksumState::Invalid
                && !self.mutator.has_changed(place)
        }) {
            return Err(ExtError::InvalidXattrBlock {
                inode: number,
                reason: "checksum invalid",
            });
        }
        Ok(bytes)
    }

    fn has_attribute<T: Read + Seek>(
        &self,
        fs: &mut T,
        number: u32,
        name: AttributeName<'_>,
    ) -> Result<bool> {
        let lists = self.read_attributes(fs, number)?;
        let mut all = lists.inode.iter().flatten().chain(&lists.block);
        Ok(all.any(|attribute| attribute.has_name(name)))
    }

    /// Stores an attribute, or removes it. It goes into the inode if there is space
    /// for it, and else into the attribute block.
    fn store_attribute<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        name: AttributeName<'_>,
        value: Option<&[u8]>,
    ) -> Result<()> {
        let mut lists = self.read_attributes(fs, number)?;
        let in_inode = lists.inode.as_mut().and_then(|list| take(list, name));
        let in_block = take(&mut lists.block, name);
        let old = [&in_inode, &in_block];
        if old
            .into_iter()
            .flatten()
            .any(|(_, attribute)| attribute.has_inode())
        {
            return Err(ExtError::ReadOnlyInode {
                inode: number,
                reason: "the attribute has an inode of its own",
            });
        }
        let Some(value) = value else {
            if in_inode.is_some() {
                self.write_inode_attributes(fs, number, lists.inode.as_deref())?;
            }
            if in_block.is_some() {
                self.write_block_attributes(fs, number, lists.place, &lists.block)?;
            }
            return Ok(());
        };
        self.add_compat(CompatFeatures::EXT_ATTR)?;
        // Without a journal, a stop must leave the old value or the new one.
        if let Some(list) = &mut lists.inode {
            let index = in_inode.as_ref().map_or(list.len(), |(index, _)| *index);
            let attribute = Attribute::new(name, value)?;
            list.try_reserve(1)?;
            list.insert(index, attribute);
            if self.write_inode_attributes(fs, number, Some(list))? {
                if in_block.is_some() {
                    self.mutator.barrier()?;
                    self.write_block_attributes(fs, number, lists.place, &lists.block)?;
                }
                return Ok(());
            }
            list.remove(index);
        }
        // The entries of a block have an order.
        let attribute = Attribute::new(name, value)?;
        let list = &mut lists.block;
        let index = list.partition_point(|other| other.order() < attribute.order());
        list.try_reserve(1)?;
        list.insert(index, attribute);
        self.write_block_attributes(fs, number, lists.place, &lists.block)?;
        if in_inode.is_some() {
            self.mutator.barrier()?;
            self.write_inode_attributes(fs, number, lists.inode.as_deref())?;
        }
        Ok(())
    }

    /// Returns `false` if the list does not fit in the inode.
    fn write_inode_attributes<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        list: Option<&[Attribute]>,
    ) -> Result<bool> {
        let Some(list) = list else {
            return Ok(false);
        };
        let mut fits = false;
        self.edit_inode(fs, number, |bytes| {
            let start = attributes(bytes);
            fits = write_inode_list(&mut bytes[start..], list);
        })?;
        Ok(fits)
    }

    fn write_block_attributes<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        place: u64,
        list: &[Attribute],
    ) -> Result<()> {
        if list.is_empty() {
            return self.put_attribute_block(fs, number, place, None);
        }
        let size = self.ext.block_size() as usize;
        let block = new_block(size, list)?.ok_or(ExtError::AttributeTooLarge)?;
        self.put_attribute_block(fs, number, place, Some(block))
    }

    /// Gives an inode other attributes in a block. `old` is its present block, or
    /// zero. A block that other inodes use too stays as it is.
    ///
    /// The caller sets the hashes, and the mutator sets the checksum.
    pub(super) fn put_attribute_block<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        old: u64,
        content: Option<Vec<u8>>,
    ) -> Result<()> {
        const USERS: core::ops::Range<usize> = 4..8;

        let users = if old == 0 {
            0
        } else {
            let bytes = self.read_attribute_block(fs, number, old)?;
            le_u32(&bytes, USERS.start)
        };
        let new = match content {
            None => 0,
            Some(content) if users == 1 => {
                return Ok(self.mutator.patch_xattr_block(fs, old, |bytes| {
                    bytes.copy_from_slice(&content);
                    Ok(())
                })?);
            }
            Some(mut content) => {
                let has_inodes = |list: Vec<Attribute>| list.iter().any(Attribute::has_inode);
                if self.ext.has_ea_inodes() && has_inodes(read_block_list(&content, number)?) {
                    return Err(ExtError::ReadOnlyInode {
                        inode: number,
                        reason: "it shares large attributes with other inodes",
                    });
                }
                content[USERS].copy_from_slice(&1_u32.to_le_bytes());
                let goal = if old == 0 {
                    self.first_goal(number)
                } else {
                    old
                };
                let (new, _) = self.mutator.allocate_run(fs, goal, 1, 1 << 48)?;
                self.mutator
                    .new_xattr_block(new, content.into_boxed_slice())?;
                new
            }
        };
        self.edit_inode(fs, number, |bytes| {
            let new = new.to_le_bytes();
            bytes[0x68..0x6C].copy_from_slice(&new[..4]);
            bytes[0x76..0x78].copy_from_slice(&new[4..6]);
        })?;
        self.adjust_block_count(fs, number, i128::from(new != 0) - i128::from(old != 0))?;
        if old == 0 {
            return Ok(());
        }
        // The old block loses its user only after the inode has the new one.
        self.mutator.barrier()?;
        if users > 1 {
            return Ok(self.mutator.patch_xattr_block(fs, old, |bytes| {
                bytes[USERS].copy_from_slice(&(users - 1).to_le_bytes());
                Ok(())
            })?);
        }
        let run = AllocationRun {
            physical_start: old,
            block_len: 1,
            kind: AllocationKind::Metadata,
        };
        Ok(self.mutator.free_allocations(fs, number, &[run])?)
    }

    /// Stores an access control list (`ext4_set_acl`). An empty one removes it.
    fn set_acl<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        name: AttributeName<'_>,
        list: &[PosixAclEntry],
    ) -> Result<()> {
        let inode = self.inode(fs, number)?;
        let kind = inode.mode() & TYPE_MASK;
        if kind == TYPE_SYMLINK || name == ACL_DEFAULT && kind != TYPE_DIRECTORY {
            return Err(ExtError::InvalidAttribute {
                reason: "a file of this type has no such access control list",
            });
        }
        let mut stored = list;
        if name == ACL_ACCESS && !list.is_empty() {
            let (bits, is_mode) = posix_acl::mode(list);
            let mode = inode.mode() & !0o777 | bits;
            self.edit_inode(fs, number, |bytes| set_mode(bytes, mode))?;
            if is_mode {
                stored = &[];
            }
        }
        if stored.is_empty() {
            if self.has_attribute(fs, number, name)? {
                self.store_attribute(fs, number, name, None)?;
            }
            return Ok(());
        }
        let value = posix_acl::encode(stored)?;
        self.store_attribute(fs, number, name, Some(&value))
    }

    /// Reads the access control list that new files of a directory get.
    pub(super) fn default_acl<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: u32,
    ) -> Result<Option<Vec<PosixAclEntry>>> {
        self.inode(fs, directory)?
            .posix_acl_default(&mut self.mutator.view(fs))
    }

    /// Gives a new inode the access control lists from its directory
    /// (`ext4_init_acl`). `access` is the list with the bits of the mode.
    pub(super) fn inherit_acl<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        default: Option<&[PosixAclEntry]>,
        access: Option<&[PosixAclEntry]>,
    ) -> Result<()> {
        for (name, list) in [(ACL_DEFAULT, default), (ACL_ACCESS, access)] {
            if let Some(list) = list {
                let value = posix_acl::encode(list)?;
                self.store_attribute(fs, number, name, Some(&value))?;
            }
        }
        Ok(())
    }
}
