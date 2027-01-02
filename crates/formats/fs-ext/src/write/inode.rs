//! Makes inodes, and changes their fields.

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::try_collect;

use super::change::Change;
use super::inline::attributes;
use super::tree::ExtCreate;
use crate::block_map::edit::capacity;
use crate::checksum::crc32c_update;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::feature_flags::{IncompatFeatures, RoCompatFeatures};
use crate::inode::InodeFlags;
use crate::io::{Read, Seek};
use crate::orphan::mapping;
use crate::posix_acl;
use crate::time::ExtTimestamp;
use crate::xattr::{set_block_acl_mode, set_ibody_acl_mode};

/// The file type bits of a mode.
pub(super) const TYPE_MASK: u16 = 0xF000;
pub(super) const TYPE_DIRECTORY: u16 = 0x4000;
pub(super) const TYPE_REGULAR: u16 = 0x8000;
pub(super) const TYPE_SYMLINK: u16 = 0xA000;
/// New files of a directory with this bit get its group.
const SET_GID: u16 = 0o2000;

/// The largest number of links (`EXT4_LINK_MAX`).
const MAX_LINKS: u16 = 65_000;
/// The part of an inode that all versions have.
const BASE_SIZE: usize = 128;
/// The size of the later fields that this crate knows.
const EXTRA_SIZE: u16 = 32;

/// A time of an inode: the offsets of its two halves.
#[derive(Clone, Copy)]
pub(super) struct TimeField {
    seconds: usize,
    extra: usize,
}

pub(super) const ACCESSED: TimeField = TimeField {
    seconds: 0x08,
    extra: 0x8C,
};
pub(super) const CHANGED: TimeField = TimeField {
    seconds: 0x0C,
    extra: 0x84,
};
pub(super) const MODIFIED: TimeField = TimeField {
    seconds: 0x10,
    extra: 0x88,
};
pub(super) const CREATED: TimeField = TimeField {
    seconds: 0x90,
    extra: 0x94,
};

/// Stores a time. A time that the inode cannot hold becomes the nearest one
/// that it can.
pub(super) fn set_time(bytes: &mut [u8], field: TimeField, time: ExtTimestamp) {
    const LOW: i64 = i32::MIN as i64;

    let extra_size = if bytes.len() > BASE_SIZE + 2 {
        usize::from(le_u16(bytes, 0x80))
    } else {
        0
    };
    let end = BASE_SIZE + extra_size.min(bytes.len() - BASE_SIZE);
    if field.seconds >= BASE_SIZE && field.seconds + 4 > end {
        return;
    }
    let has_extra = field.extra + 4 <= end;
    let high = if has_extra { LOW + (1 << 34) } else { -LOW };
    let seconds = time.seconds.clamp(LOW, high - 1);
    // The low half has a sign, so the rest counts from the smallest value.
    let epoch = u32::try_from((seconds - LOW) >> 32).unwrap_or(0);
    let low = seconds.to_le_bytes();
    bytes[field.seconds..field.seconds + 4].copy_from_slice(&low[..4]);
    if has_extra {
        let extra = time.nanoseconds.min(999_999_999) << 2 | epoch;
        bytes[field.extra..field.extra + 4].copy_from_slice(&extra.to_le_bytes());
    }
}

fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(super) fn set_owner(bytes: &mut [u8], uid: Option<u32>, gid: Option<u32>) {
    for (id, low, high) in [(uid, 0x02, 0x78), (gid, 0x18, 0x7A)] {
        if let Some(id) = id {
            let [a, b, c, d] = id.to_le_bytes();
            bytes[low..low + 2].copy_from_slice(&[a, b]);
            bytes[high..high + 2].copy_from_slice(&[c, d]);
        }
    }
}

pub(super) fn set_mode(bytes: &mut [u8], mode: u16) {
    set_u16(bytes, 0x00, mode);
}

pub(super) fn set_size(bytes: &mut [u8], size: u64) {
    let size = size.to_le_bytes();
    bytes[0x04..0x08].copy_from_slice(&size[..4]);
    bytes[0x6C..0x70].copy_from_slice(&size[4..]);
}

pub(super) fn set_flags(bytes: &mut [u8], flags: InodeFlags) {
    set_u32(bytes, 0x20, flags.bits());
}

/// Makes the block map or the extent tree empty.
pub(super) fn set_empty_map(ext: &Ext, bytes: &mut [u8]) {
    bytes[0x28..0x64].fill(0);
    let mut flags = InodeFlags::from_bits_retain(le_u32(bytes, 0x20));
    if ext.incompat.contains(IncompatFeatures::EXTENTS) {
        flags |= InodeFlags::EXTENTS_FL;
        // The magic number, no entries, and space for four.
        bytes[0x28..0x2E].copy_from_slice(&[0x0A, 0xF3, 0, 0, 4, 0]);
    }
    set_flags(bytes, flags - InodeFlags::INLINE_DATA_FL);
}

/// Adds `delta` filesystem blocks to the count of an inode
/// (`ext4_inode_blocks_set`).
fn add_blocks(ext: &Ext, number: u32, bytes: &mut [u8], delta: i128) -> Result<()> {
    let sectors = i128::from(ext.block_size() / 512);
    let mut flags = InodeFlags::from_bits_retain(le_u32(bytes, 0x20));
    let mut count = i128::from(le_u32(bytes, 0x1C));
    if ext.has_huge_files() {
        count |= i128::from(le_u16(bytes, 0x74)) << 32;
        if flags.contains(InodeFlags::HUGE_FILE_FL) {
            count *= sectors;
        }
    }
    let count = count + delta * sectors;
    let count = u64::try_from(count).map_err(|_| ExtError::InvalidInode {
        inode: number,
        reason: "its block count is too small",
    })?;
    flags.remove(InodeFlags::HUGE_FILE_FL);
    let stored = if u32::try_from(count).is_ok() {
        count
    } else if !ext.has_huge_files() {
        return Err(ExtError::FileTooLarge);
    } else if count < 1 << 48 {
        count
    } else {
        flags |= InodeFlags::HUGE_FILE_FL;
        count / u64::from(ext.block_size() / 512)
    };
    if stored >= 1 << 48 {
        return Err(ExtError::FileTooLarge);
    }
    let stored = stored.to_le_bytes();
    bytes[0x1C..0x20].copy_from_slice(&stored[..4]);
    bytes[0x74..0x76].copy_from_slice(&stored[4..6]);
    set_flags(bytes, flags);
    Ok(())
}

/// The largest size of a file with these flags (`ext4_max_size` and
/// `ext4_max_bitmap_size`).
pub(super) fn size_limit(ext: &Ext, flags: InodeFlags) -> u64 {
    let block_size = u64::from(ext.block_size());
    let mut blocks = u64::from(u32::MAX);
    if !flags.contains(InodeFlags::EXTENTS_FL) {
        blocks = capacity(ext.block_size()).min(blocks);
    }
    if !ext.has_huge_files() {
        // The count of blocks has 32 bits, and counts the pointer blocks too.
        let pointers = block_size / 4;
        let map = 3 + 2 * pointers + pointers * pointers;
        let most = u64::from(u32::MAX) / (block_size / 512);
        blocks = blocks.min(most.saturating_sub(map));
    }
    blocks * block_size
}

impl Change<'_> {
    /// Changes the bytes of an inode.
    pub(super) fn edit_inode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        edit: impl FnOnce(&mut [u8]),
    ) -> Result<()> {
        Ok(self.mutator.patch_inode_scratch(fs, inode, |bytes| {
            edit(bytes);
            Ok(())
        })?)
    }

    /// Runs `operation`, and counts the blocks that it allocates and frees for
    /// `inode`.
    pub(super) fn count_blocks<T: Read + Seek, R>(
        &mut self,
        fs: &mut T,
        inode: u32,
        operation: impl FnOnce(&mut Self, &mut T) -> Result<R>,
    ) -> Result<R> {
        let before = self.mutator.net_blocks();
        let result = operation(self, fs)?;
        let delta = self.mutator.net_blocks() - before;
        self.adjust_block_count(fs, inode, delta)?;
        Ok(result)
    }

    /// Changes the block count of an inode.
    pub(super) fn adjust_block_count<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        delta: i128,
    ) -> Result<()> {
        if delta == 0 {
            return Ok(());
        }
        let ext = self.ext;
        Ok(self
            .mutator
            .patch_inode_scratch(fs, inode, |bytes| Ok(add_blocks(ext, inode, bytes, delta)?))?)
    }

    /// Frees the last blocks of a file, down to the logical block `keep`.
    /// Returns whether there are more, after `limit` logical blocks.
    pub(super) fn cut<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        keep: u64,
        limit: u32,
    ) -> Result<bool> {
        self.count_blocks(fs, inode, |change, fs| {
            Ok(mapping::cut(
                change.ext,
                fs,
                &mut change.mutator,
                inode,
                keep,
                limit,
            )?)
        })
    }

    /// Stores the size of a file, and sets the feature for large files if it is
    /// necessary.
    pub(super) fn set_file_size<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        size: u64,
    ) -> Result<()> {
        if i32::try_from(size).is_err() {
            self.set_ro_compat(RoCompatFeatures::LARGE_FILE, RoCompatFeatures::empty())?;
        }
        let time = self.time;
        self.edit_inode(fs, inode, |bytes| {
            set_size(bytes, size);
            set_time(bytes, MODIFIED, time);
            set_time(bytes, CHANGED, time);
        })
    }

    /// Notes a change of the entries of a directory, or of the attributes.
    pub(super) fn touch<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        content: bool,
    ) -> Result<()> {
        let time = self.time;
        self.edit_inode(fs, inode, |bytes| {
            if content {
                set_time(bytes, MODIFIED, time);
            }
            set_time(bytes, CHANGED, time);
        })
    }

    /// Adds a link to an inode. A directory with too many subdirectories has
    /// the count 1, which means that it is not known.
    pub(super) fn add_link<T: Read + Seek>(&mut self, fs: &mut T, inode: u32) -> Result<()> {
        let links = self.links(fs, inode)?;
        let is_directory = self.inode(fs, inode)?.is_directory();
        let many = is_directory && self.ext.ro_compat.contains(RoCompatFeatures::DIR_NLINK);
        let links = match links {
            1 if many => 1,
            links if links < MAX_LINKS => links + 1,
            _ if many => 1,
            _ => return Err(ExtError::TooManyLinks { inode }),
        };
        self.set_links(fs, inode, links)
    }

    /// Removes the link that the `..` entry of a subdirectory was.
    pub(super) fn remove_directory_link<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
    ) -> Result<()> {
        let links = self.links(fs, inode)?;
        if links > 2 {
            self.set_links(fs, inode, links - 1)?;
        }
        Ok(())
    }

    fn links<T: Read + Seek>(&self, fs: &mut T, inode: u32) -> Result<u16> {
        Ok(le_u16(&self.mutator.current_inode_bytes(fs, inode)?, 0x1A))
    }

    pub(super) fn set_links<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        links: u16,
    ) -> Result<()> {
        self.edit_inode(fs, inode, |bytes| set_u16(bytes, 0x1A, links))
    }

    /// Makes an empty inode near `parent`. `kind` is the file type.
    pub(super) fn new_inode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        parent: u32,
        kind: u16,
        create: &ExtCreate,
    ) -> Result<u32> {
        /// Flags that a new file takes from its directory.
        const INHERITED: InodeFlags = InodeFlags::SECRM_FL
            .union(InodeFlags::UNRM_FL)
            .union(InodeFlags::COMPR_FL)
            .union(InodeFlags::SYNC_FL)
            .union(InodeFlags::NODUMP_FL)
            .union(InodeFlags::NOATIME_FL)
            .union(InodeFlags::NOCOMPR_FL)
            .union(InodeFlags::JOURNAL_DATA_FL)
            .union(InodeFlags::NOTAIL_FL)
            .union(InodeFlags::DIRSYNC_FL);

        let is_directory = kind == TYPE_DIRECTORY;
        let directory = self.inode(fs, parent)?;
        let (parent_flags, parent_mode) = (directory.flags(), directory.mode());
        let mut mode = create.mode & !TYPE_MASK;
        let mut gid = create.gid;
        if parent_mode & SET_GID != 0 {
            gid = directory.gid();
            if is_directory {
                mode |= SET_GID;
            }
        }
        let default = if kind == TYPE_SYMLINK {
            None
        } else {
            self.default_acl(fs, parent)?
        };
        let mut access = None;
        if let Some(list) = &default {
            let mut list = try_collect(list.iter().cloned())?;
            mode = posix_acl::inherit(&mut list, mode);
            access = (!posix_acl::mode(&list).1).then_some(list);
        }
        let flags = parent_flags
            & match kind {
                TYPE_DIRECTORY => INHERITED,
                TYPE_REGULAR => INHERITED - InodeFlags::DIRSYNC_FL,
                _ => InodeFlags::NODUMP_FL | InodeFlags::NOATIME_FL,
            };
        let group = (parent - 1) / self.ext.inodes_per_group();
        let number = self.mutator.allocate_inode(fs, group, is_directory)?;
        let (ext, time) = (self.ext, self.time);
        // A new generation tells the old file with this number from this one.
        let old = le_u32(&self.mutator.current_inode_bytes(fs, number)?, 0x64);
        let mut generation = crc32c_update(old, &time.seconds.to_le_bytes());
        generation = crc32c_update(generation, &time.nanoseconds.to_le_bytes());
        generation = crc32c_update(generation, &number.to_le_bytes());
        self.edit_inode(fs, number, |bytes| {
            bytes.fill(0);
            if let Some(space) = bytes
                .len()
                .checked_sub(BASE_SIZE)
                .filter(|&space| space > 0)
            {
                let size = EXTRA_SIZE.min(u16::try_from(space).unwrap_or(u16::MAX));
                set_u16(bytes, 0x80, size);
            }
            set_mode(bytes, kind | mode);
            set_owner(bytes, Some(create.uid), Some(gid));
            set_u16(bytes, 0x1A, if is_directory { 2 } else { 1 });
            set_u32(bytes, 0x64, generation);
            set_flags(bytes, flags);
            for (field, own) in [
                (ACCESSED, create.accessed),
                (CHANGED, None),
                (MODIFIED, create.modified),
                (CREATED, create.created),
            ] {
                set_time(bytes, field, own.unwrap_or(time));
            }
            if matches!(kind, TYPE_DIRECTORY | TYPE_REGULAR) {
                set_empty_map(ext, bytes);
            }
        })?;
        let default = default.as_deref().filter(|_| is_directory);
        self.inherit_acl(fs, number, default, access.as_deref())?;
        Ok(number)
    }

    /// Changes the permission bits, also in the access control list.
    pub(super) fn change_mode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        mode: u16,
    ) -> Result<()> {
        let inode = self.inode(fs, number)?;
        let changes_list = (inode.mode() ^ mode) & 0o777 != 0;
        let block = inode.xattr_block_number();
        let in_inode = self.mutator.patch_inode_scratch(fs, number, |bytes| {
            set_mode(bytes, mode);
            let start = attributes(bytes);
            if changes_list {
                set_ibody_acl_mode(&mut bytes[start..], number, mode)?;
            }
            Ok(())
        });
        in_inode?;
        if changes_list && block != 0 {
            self.change_block_mode(fs, number, block, mode)?;
        }
        Ok(())
    }

    /// Changes the access control list in the attribute block of an inode. A
    /// block that other inodes use too stays as it is, and the inode gets a copy.
    fn change_block_mode<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        block: u64,
        mode: u16,
    ) -> Result<()> {
        let mut bytes = self.read_attribute_block(fs, number, block)?;
        if !set_block_acl_mode(&mut bytes, number, mode)? {
            return Ok(());
        }
        self.put_attribute_block(fs, number, block, Some(bytes))
    }

    /// The block of the volume to start the search for space for a file.
    pub(super) fn first_goal(&self, inode: u32) -> u64 {
        let group = (inode - 1) / self.ext.inodes_per_group();
        u64::from(self.ext.first_data_block)
            + u64::from(group) * u64::from(self.ext.blocks_per_group)
    }
}

#[cfg(test)]
mod tests {
    use super::{CHANGED, CREATED, set_time};
    use crate::time::{ExtTimestamp, base_timestamp, decode_extended_timestamp};
    use fsmnt_parser_core::bytes::le_u32;

    fn stored(size: usize, seconds: i64) -> ExtTimestamp {
        let mut bytes = vec![0; size];
        if size > 128 {
            bytes[0x80] = 32;
        }
        let time = ExtTimestamp {
            seconds,
            nanoseconds: 7,
        };
        set_time(&mut bytes, CHANGED, time);
        set_time(&mut bytes, CREATED, time);
        let base = le_u32(&bytes, 0x0C);
        if size > 128 {
            decode_extended_timestamp(base, le_u32(&bytes, 0x84))
        } else {
            base_timestamp(base)
        }
    }

    #[test]
    fn a_time_keeps_its_value_or_goes_to_the_nearest_one() {
        for seconds in [
            0,
            -1,
            1 << 31,
            (1 << 32) + 5,
            15_032_385_535,
            i32::MIN.into(),
        ] {
            let time = stored(256, seconds);
            assert_eq!((time.seconds, time.nanoseconds), (seconds, 7));
        }
        assert_eq!(stored(256, i64::MAX).seconds, 15_032_385_535);
        assert_eq!(stored(256, i64::MIN).seconds, i32::MIN.into());
        assert_eq!(stored(128, 1 << 33).seconds, i32::MAX.into());
        assert_eq!(stored(128, -5).seconds, -5);
    }
}
