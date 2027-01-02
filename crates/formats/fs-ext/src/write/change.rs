//! One operation: its changes of the metadata.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_box, try_to_vec, try_zeroed};

use super::superblock;
use crate::block_group::SystemBlocks;
use crate::error::Result;
use crate::ext::Ext;
use crate::feature_flags::{CompatFeatures, RoCompatFeatures};
use crate::inode::ExtInode;
use crate::io::{Read, Seek, SeekFrom};
use crate::orphan::mapping::{self, MappedRun};
use crate::orphan::mutator::{Mutator, Sealed, Volume};
use crate::time::ExtTimestamp;

/// The changes of one operation. They are only in memory.
pub(super) struct Change<'a> {
    pub(super) ext: &'a Ext,
    /// It is on the heap, because it is large for the stack of a kernel.
    pub(super) mutator: Box<Mutator<'a>>,
    pub(super) time: ExtTimestamp,
    system: &'a SystemBlocks,
    has_journal: bool,
    orphans: Vec<u32>,
}

impl<'a> Change<'a> {
    pub(super) fn new(
        volume: Volume<'a>,
        has_journal: bool,
        orphans: &[u32],
        time: ExtTimestamp,
    ) -> Result<Self> {
        Ok(Self {
            ext: volume.ext,
            mutator: try_box(Mutator::live(volume, !has_journal)?)?,
            time,
            system: volume.system,
            has_journal,
            orphans: try_to_vec(orphans)?,
        })
    }

    pub(super) const fn has_journal(&self) -> bool {
        self.has_journal
    }

    /// The place of a byte of a file in its block.
    pub(super) fn offset_in_block(&self, position: u64) -> usize {
        let offset = position % u64::from(self.ext.block_size());
        usize::try_from(offset).expect("the size of a block fits in memory")
    }

    /// Ends the operation. Returns its blocks and the new list of orphans.
    pub(super) fn seal<T: Read + Seek>(self, fs: &mut T) -> Result<(Sealed, Vec<u32>)> {
        Ok((self.mutator.seal(fs)?, self.orphans))
    }

    /// Reads an inode with the changes of this operation.
    pub(super) fn inode<T: Read + Seek>(&self, fs: &mut T, number: u32) -> Result<ExtInode<'a>> {
        let bytes = self.mutator.current_inode_bytes(fs, number)?;
        self.ext.parse_inode(number, &bytes)
    }

    pub(super) fn find_run<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        logical: u32,
    ) -> Result<MappedRun> {
        let run = mapping::find_run(self.ext, fs, &mut self.mutator, inode, logical)?;
        if let MappedRun::Mapped { physical, len, .. } = run {
            // A damaged file must not lead to the metadata of the volume.
            self.system.check(physical, len.into())?;
        }
        Ok(run)
    }

    /// Returns an error if the filesystem uses one of the blocks for itself.
    pub(super) fn check_blocks(&self, first: u64, count: u64) -> Result<()> {
        self.system.check(first, count)
    }

    pub(super) fn map_run<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inode: u32,
        run: (u32, u64, u32),
    ) -> Result<()> {
        Ok(mapping::map_run(
            self.ext,
            fs,
            &mut self.mutator,
            inode,
            run,
        )?)
    }

    /// Stages a new block of a file with `data` at its start.
    pub(super) fn put_data(&mut self, block: u64, data: &[u8]) -> Result<()> {
        let mut content = try_zeroed(self.ext.block_size() as usize)?;
        content[..data.len()].copy_from_slice(data);
        Ok(self
            .mutator
            .put_file_block(block, content.into_boxed_slice())?)
    }

    pub(super) fn read_block<T: Read + Seek>(&self, fs: &mut T, block: u64) -> Result<Vec<u8>> {
        let size = self.ext.block_size();
        let mut bytes = try_zeroed(size as usize)?;
        let mut view = self.mutator.view(fs);
        view.seek(SeekFrom::Start(block * u64::from(size)))?;
        view.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn superblock_u32(&self, field: usize) -> u32 {
        let (_, offset) = self.ext.superblock_host();
        le_u32(self.mutator.superblock_bytes(), offset + field)
    }

    /// Changes the bytes of the superblock.
    pub(super) fn edit_superblock(&mut self, edit: impl FnOnce(&mut [u8])) -> Result<()> {
        let (_, offset) = self.ext.superblock_host();
        Ok(self.mutator.patch_superblock_bytes(|bytes| {
            edit(&mut bytes[offset..offset + superblock::SIZE]);
            Ok(())
        })?)
    }

    fn set_superblock_u32(&mut self, field: usize, value: u32) -> Result<()> {
        self.edit_superblock(|bytes| bytes[field..][..4].copy_from_slice(&value.to_le_bytes()))
    }

    /// Adds a feature that other systems can ignore.
    pub(super) fn add_compat(&mut self, feature: CompatFeatures) -> Result<()> {
        let old = self.superblock_u32(superblock::COMPAT);
        let new = old | feature.bits();
        if new != old {
            self.set_superblock_u32(superblock::COMPAT, new)?;
        }
        Ok(())
    }

    /// Changes the features that other systems can ignore if they only read.
    pub(super) fn set_ro_compat(
        &mut self,
        add: RoCompatFeatures,
        remove: RoCompatFeatures,
    ) -> Result<()> {
        let old = self.superblock_u32(superblock::RO_COMPAT);
        let new = (old | add.bits()) & !remove.bits();
        if new != old {
            self.set_superblock_u32(superblock::RO_COMPAT, new)?;
        }
        Ok(())
    }

    /// Puts an inode on the list of orphans: a recovery frees it if it has no
    /// links, and else cuts it to its size.
    ///
    /// A volume without a journal has no list, as in Linux.
    pub(super) fn add_orphan<T: Read + Seek>(&mut self, fs: &mut T, inode: u32) -> Result<()> {
        if !self.has_journal() || self.orphans.contains(&inode) {
            return Ok(());
        }
        let next = self.orphans.first().copied().unwrap_or(0);
        self.set_orphan_link(fs, inode, next)?;
        self.set_superblock_u32(superblock::LAST_ORPHAN, inode)?;
        self.orphans.try_reserve(1)?;
        self.orphans.insert(0, inode);
        Ok(())
    }

    /// Takes an inode off the list of orphans, if it is there.
    pub(super) fn remove_orphan<T: Read + Seek>(&mut self, fs: &mut T, inode: u32) -> Result<()> {
        let Some(index) = self.orphans.iter().position(|&orphan| orphan == inode) else {
            return Ok(());
        };
        let next = self.orphans.get(index + 1).copied().unwrap_or(0);
        match index.checked_sub(1) {
            Some(before) => self.set_orphan_link(fs, self.orphans[before], next)?,
            None => self.set_superblock_u32(superblock::LAST_ORPHAN, next)?,
        }
        self.set_orphan_link(fs, inode, 0)?;
        self.orphans.remove(index);
        Ok(())
    }

    /// The list uses the field of the deletion time.
    fn set_orphan_link<T: Read + Seek>(&mut self, fs: &mut T, inode: u32, next: u32) -> Result<()> {
        Ok(self.mutator.patch_inode_scratch(fs, inode, |bytes| {
            bytes[0x14..0x18].copy_from_slice(&next.to_le_bytes());
            Ok(())
        })?)
    }
}
