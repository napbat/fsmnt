//! Reads the inode tables of all block groups in one pass.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{try_push, try_zeroed};

use super::ExtInode;
use crate::checksum::ChecksumState;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::io::{Progress, Read, Seek, SeekFrom};

/// `EXT4_BG_INODE_UNINIT`: no inode of the group was ever in use.
const INODE_UNINIT: u16 = 0x0001;

/// The part of an inode table that can hold inodes in use.
struct InodeTable {
    offset: u64,
    first_inode: u32,
    count: u32,
}

/// A scan of the inode tables, in the order in which they are on the disk.
///
/// A lookup of each inode costs one random read for each. The scan is much
/// faster if a program needs most of the inodes.
pub struct InodeScan<'e> {
    ext: &'e Ext,
    tables: Vec<InodeTable>,
    inode_count: u64,
    /// The inodes that the volume states, but that its source cannot hold.
    missing: u64,
}

impl core::fmt::Debug for InodeScan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InodeScan")
            .field("tables", &self.tables.len())
            .field("inode_count", &self.inode_count)
            .field("missing", &self.missing)
            .finish_non_exhaustive()
    }
}

impl<'e> InodeScan<'e> {
    fn new(ext: &'e Ext, source_length: u64) -> Result<Self> {
        let inode_size = u64::from(ext.inode_size);
        let mut scan = Self {
            ext,
            tables: Vec::new(),
            inode_count: 0,
            missing: 0,
        };
        // Damaged descriptors can name the same table for millions of groups.
        let mut readable = source_length / inode_size;
        for (group, descriptor) in (0..ext.group_count).zip(&ext.group_descs) {
            let Some(before) = group
                .checked_mul(ext.inodes_per_group)
                .filter(|before| *before < ext.inodes_count)
            else {
                break;
            };
            let in_group = ext.inodes_per_group.min(ext.inodes_count - before);
            // Without checksums, and for a damaged descriptor, all inodes count.
            // The table can hold old data then, where nothing was in use.
            let knows_unused = (ext.has_metadata_csum() || ext.has_gdt_csum())
                && descriptor.checksum != ChecksumState::Invalid;
            let used = match knows_unused {
                true if descriptor.flags & INODE_UNINIT != 0 => 0,
                true => in_group.min(
                    ext.inodes_per_group
                        .saturating_sub(descriptor.itable_unused),
                ),
                false => in_group,
            };
            let Ok(offset) = ext.inode_offset(group, 0) else {
                scan.missing += u64::from(used);
                continue;
            };
            let held = (source_length.saturating_sub(offset) / inode_size).min(readable);
            let count = u32::try_from(held).map_or(used, |held| held.min(used));
            scan.missing += u64::from(used - count);
            if count > 0 {
                readable -= u64::from(count);
                scan.inode_count += u64::from(count);
                let table = InodeTable {
                    offset,
                    first_inode: before + 1,
                    count,
                };
                try_push(&mut scan.tables, table)?;
            }
        }
        scan.tables.sort_unstable_by_key(|table| table.offset);
        Ok(scan)
    }

    /// The number of inodes that the scan reads.
    #[must_use]
    pub fn inode_count(&self) -> u64 {
        self.inode_count
    }

    /// The parts of the source that [`for_each`](Self::for_each) reads, in its
    /// order.
    pub fn ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let inode_size = u64::from(self.ext.inode_size);
        self.tables
            .iter()
            .map(move |table| table.offset..table.offset + u64::from(table.count) * inode_size)
    }

    /// Calls `visit` with each inode that is [in use](ExtInode::is_in_use).
    ///
    /// An inode with a wrong [checksum](ExtInode::checksum_state) is included. It can
    /// come from a table that was never initialized.
    ///
    /// `progress` gets the number of inodes that are done, and all inodes. It
    /// returns `false` to cancel.
    ///
    /// Returns the number of inodes that could not be read.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::Cancelled`] if `progress` cancels, or an error if an
    /// allocation fails.
    pub fn for_each<T: Read + Seek>(
        &self,
        fs: &mut T,
        progress: &mut dyn Progress,
        mut visit: impl FnMut(ExtInode<'e>),
    ) -> Result<u64> {
        let mut damaged = 0;
        let unreadable = self.for_each_record(fs, progress, |_, number, record| {
            if !is_in_use(record) {
                return Ok(());
            }
            match self.ext.parse_inode(number, record) {
                Ok(inode) => visit(inode),
                Err(ExtError::OutOfMemory) => return Err(ExtError::OutOfMemory),
                Err(_) => damaged += 1,
            }
            Ok(())
        })?;
        Ok(unreadable + damaged)
    }

    /// Calls `visit` with the number and the bytes of each record, also of the ones that
    /// no file uses. It works as [`for_each`](Self::for_each).
    pub(crate) fn for_each_record<T: Read + Seek>(
        &self,
        fs: &mut T,
        progress: &mut dyn Progress,
        mut visit: impl FnMut(&mut T, u32, &[u8]) -> Result<()>,
    ) -> Result<u64> {
        let inode_size = usize::from(self.ext.inode_size);
        let mut block = try_zeroed(self.ext.block_size as usize)?;
        let per_block = self.ext.block_size / u32::from(self.ext.inode_size);
        let mut unreadable = self.missing;
        let mut done = 0;
        for table in &self.tables {
            let mut index = 0;
            while index < table.count {
                if !progress.report(done, self.inode_count) {
                    return Err(ExtError::Cancelled);
                }
                let count = per_block.min(table.count - index);
                let offset = table.offset + u64::from(index) * u64::from(self.ext.inode_size);
                let records = &mut block[..count as usize * inode_size];
                let read = fs
                    .seek(SeekFrom::Start(offset))
                    .and_then(|_| fs.read_exact(records));
                if read.is_ok() {
                    for (record, number) in records
                        .chunks_exact(inode_size)
                        .zip(table.first_inode + index..)
                    {
                        visit(fs, number, record)?;
                    }
                } else {
                    unreadable += u64::from(count);
                }
                index += count;
                done += u64::from(count);
            }
        }
        if !progress.report(done, self.inode_count) {
            return Err(ExtError::Cancelled);
        }
        Ok(unreadable)
    }
}

/// Does the same as [`ExtInode::is_in_use`] before the work of parsing. Most
/// records of a table are often free.
pub(crate) fn is_in_use(record: &[u8]) -> bool {
    let (mode, links, deletion_time) = (
        le_u16(record, 0x00),
        le_u16(record, 0x1A),
        le_u32(record, 0x14),
    );
    mode != 0 && links > 0 && deletion_time == 0
}

impl Ext {
    /// Prepares a scan of all inode tables.
    ///
    /// `source_length` is the number of bytes that the source of the volume
    /// has. It limits the scan if the volume is damaged or cut off.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn inode_scan(&self, source_length: u64) -> Result<InodeScan<'_>> {
        InodeScan::new(self, source_length)
    }

    /// Number of directories that the block groups state.
    ///
    /// It is only good for an estimate, because nothing checks it.
    #[must_use]
    pub fn directory_count(&self) -> u64 {
        self.group_descs
            .iter()
            .map(|group| u64::from(group.used_dirs_count))
            .sum()
    }
}

#[cfg(test)]
mod tests;
