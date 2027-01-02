//! How the next snapshot gets to the source.
//!
//! 1. With the lock of the metadata, a commit takes all changed blocks, chooses the
//!    places of the system blocks, and makes the superblock. Changes after that belong
//!    to the snapshot after this one.
//! 2. Without that lock, it writes the blocks. All of them go to places that the last
//!    snapshot does not use. Then it flushes the source.
//! 3. It writes the superblock with the older serial number, and flushes again.
//!
//! If a step fails, the commit stays. The next one starts with the same writes,
//! because nobody knows whether the source has the superblock.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_to_vec, try_zeroed};
use spin::Once;

use super::blocks::BlockMap;
use super::{Metadata, Qnx6Writer};
use crate::Result;
use crate::inode::QNX6_INODE_SIZE;
use crate::io::WriteAt;
use crate::qnx6_crc32;
use crate::superblock::{QNX6_BOOT_AREA_SIZE, SuperblockCopy};
use crate::tree::TreeDescriptor;

/// The offsets of the trees in the superblock.
const INODES: usize = 72;
const BITMAP: usize = 152;
const LONG_NAMES: usize = 232;

/// A snapshot that does not change, and is not on the source yet.
pub(super) struct Frozen {
    /// The blocks of files, directories and long names.
    pub(super) blocks: BlockMap,
    /// The blocks of the system area, by their place in the volume.
    pub(super) system: BlockMap,
    superblock: Vec<u8>,
    copy: SuperblockCopy,
    /// The number of the last change in the snapshot.
    changes: u64,
}

impl Metadata {
    /// Starts a commit. Without memory for it, nothing changes.
    fn freeze(&mut self) -> Result<()> {
        let geometry = self.geometry;
        let cell = Shared::try_new(Once::new())?;
        let snapshot = self.space.snapshot()?;

        let words = geometry.size() / 8;
        let bitmap = (0..self.system.bitmap.leaves())
            .map(|leaf| (self.system.bitmap.leaf(leaf), leaf as usize * words))
            .filter(|(_, first)| self.space.has_changed(*first..first + words))
            .map(|(block, first)| {
                let bytes = try_zeroed(geometry.size()).map(|mut bytes| {
                    self.space.store(first, &mut bytes);
                    bytes
                });
                (block, bytes.map_err(Into::into))
            });
        let inodes = self.inodes.iter().map(|(index, bytes)| {
            let block = self.system.inodes.leaf(index);
            (block, try_to_vec(bytes).map_err(Into::into))
        });
        let mut system = self.system.change(geometry, bitmap.chain(inodes))?;

        let order = geometry.order;
        let mut superblock = try_to_vec(&self.superblock)?;
        order.write_u64(&mut superblock, 8, self.serial.wrapping_add(1));
        order.write_u32(&mut superblock, 20, self.time);
        order.write_u32(&mut superblock, 56, self.free_inodes);
        order.write_u32(&mut superblock, 64, self.space.unused());
        let trees = [(INODES, self.system.inodes), (BITMAP, self.system.bitmap)];
        for (offset, tree) in trees {
            for (index, pointer) in self.system.pointers(&system, tree).iter().enumerate() {
                order.write_u32(&mut superblock, offset + 8 + index * 4, *pointer);
            }
        }
        let offset = LONG_NAMES;
        self.long_names
            .store(&mut superblock, offset, offset + 8, offset + 72, order);
        let checksum = qnx6_crc32(&superblock[8..]);
        order.write_u32(&mut superblock, 4, checksum);

        // Nothing fails from here on.
        self.system.apply(&mut system);
        self.space.start_commit(snapshot);
        self.inodes = BlockMap::new();
        cell.call_once(|| Frozen {
            blocks: core::mem::take(&mut self.blocks),
            system: system.blocks,
            superblock,
            copy: match self.copy {
                SuperblockCopy::Primary => SuperblockCopy::Secondary,
                SuperblockCopy::Secondary => SuperblockCopy::Primary,
            },
            changes: self.changes,
        });
        self.frozen = Some(cell);
        Ok(())
    }

    /// The commit is complete.
    fn thaw(&mut self, frozen: &Frozen) {
        self.space.end_commit();
        self.serial = self.serial.wrapping_add(1);
        self.copy = frozen.copy;
        self.frozen = None;
    }
}

impl<S: WriteAt> Qnx6Writer<S> {
    /// Makes all changes until now durable, as one snapshot.
    ///
    /// Several calls at the same time share a snapshot: a call that waited for another
    /// one returns at once if that one had its changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the source fails. The changes stay in memory, and the next
    /// call tries again. The source then has the last snapshot, or the new one.
    pub fn flush(&self) -> Result<()> {
        let wanted = self.metadata.share().changes;
        let mut done = self.journal.lock();
        // A commit that failed comes first.
        self.write_snapshot(&mut done)?;
        if *done < wanted {
            self.metadata.lock().freeze()?;
            self.write_snapshot(&mut done)?;
        }
        Ok(())
    }

    /// Writes the frozen snapshot, if there is one.
    fn write_snapshot(&self, done: &mut u64) -> Result<()> {
        let frozen = self.metadata.share().frozen.clone();
        let Some(frozen) = frozen.as_ref().and_then(|frozen| frozen.get()) else {
            return Ok(());
        };
        for (number, bytes) in frozen.system.iter().chain(frozen.blocks.iter()) {
            self.source
                .write_all_at(self.geometry.offset(number), bytes)?;
        }
        self.source.flush()?;
        let offset = match frozen.copy {
            SuperblockCopy::Primary => QNX6_BOOT_AREA_SIZE,
            SuperblockCopy::Secondary => self.geometry.offset(self.geometry.blocks),
        };
        self.source.write_all_at(offset, &frozen.superblock)?;
        self.source.flush()?;
        self.metadata.lock().thaw(frozen);
        *done = frozen.changes;
        Ok(())
    }
}

/// The offsets of the tree in an inode record.
pub(super) fn store_inode_tree(tree: &TreeDescriptor, record: &mut [u8], order: crate::ByteOrder) {
    debug_assert_eq!(record.len(), QNX6_INODE_SIZE);
    tree.store(record, 0, 36, 100, order);
}
