//! Reads all inodes and names of a subvolume in one pass over its tree.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u64;
use fsmnt_parser_core::io::{Progress, ReadAt};
use fsmnt_parser_core::memory::try_push;

use super::Btrfs;
use crate::item::{
    BtrfsFileType, BtrfsInode, DIR_INDEX_KEY, FIRST_FREE_OBJECT_ID, INODE_ITEM_KEY,
    ROOT_BACKREF_KEY, ROOT_ITEM_KEY, parse_directory_entries,
};
use crate::tree::{BlockPointer, ItemRef};
use crate::{BtrfsDirEntry, BtrfsEntry, BtrfsError, DiskKey, Result};

/// What [`Btrfs::scan_subvolume`] finds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtrfsRecord {
    /// An inode of the subvolume.
    Inode {
        /// The number of the inode.
        object_id: u64,
        /// Its metadata.
        inode: BtrfsInode,
    },
    /// A name in a directory of the subvolume.
    Name {
        /// The inode number of the directory.
        directory: u64,
        /// The name and what it refers to. This can be another subvolume.
        entry: BtrfsDirEntry,
    },
}

impl<R: ReadAt> Btrfs<R> {
    /// Calls `visit` with each inode and each name of the subvolume `tree_id`.
    ///
    /// A lookup of each inode needs several blocks of the tree for each. The
    /// scan reads each block only one time. The records come in the order of
    /// the inode numbers, and the changes of a tree log come at the end. An
    /// inode can come after its names.
    ///
    /// `progress` gets the number of blocks that are done, and 0 because the
    /// total is not known. It returns `false` to cancel.
    ///
    /// Returns the number of blocks and records that are damaged or that could
    /// not be read.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume has no such subvolume, and
    /// [`BtrfsError::Cancelled`] if `progress` cancels.
    pub fn scan_subvolume(
        &self,
        tree_id: u64,
        progress: &mut dyn Progress,
        mut visit: impl FnMut(BtrfsRecord),
    ) -> Result<u64> {
        let root = self.lookup_tree_root(tree_id)?;
        let generation = self.state.active_generation;
        let mut unreadable = 0;
        let mut done = 0;
        // See `collect_items_raw`: no block can come two times.
        let mut pending = Vec::new();
        try_push(&mut pending, BlockPointer::from(root))?;
        while let Some(next) = pending.pop() {
            if !progress.report(done, 0) {
                return Err(BtrfsError::Cancelled);
            }
            done += 1;
            let block = match self.read_tree_block(&next, tree_id) {
                Ok(block) => block,
                Err(BtrfsError::OutOfMemory) => return Err(BtrfsError::OutOfMemory),
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            for item in block.items() {
                if self.state.log_overlay.replaces(tree_id, item.key) {
                    continue;
                }
                match visit_item(tree_id, item, generation, &mut visit) {
                    Ok(()) => {}
                    Err(BtrfsError::OutOfMemory) => return Err(BtrfsError::OutOfMemory),
                    Err(_) => unreadable += 1,
                }
            }
            for (_, child) in block.children().rev() {
                try_push(&mut pending, child)?;
            }
            self.state.node_buffers.put(block.into_data());
        }
        for item in self.state.log_overlay.logged_items(tree_id) {
            if visit_item(tree_id, item.into(), generation, &mut visit).is_err() {
                unreadable += 1;
            }
        }
        Ok(unreadable)
    }

    /// Whether the volume has a tree log for the subvolume `tree_id`.
    ///
    /// The log can remove the last name of a file, but the inode of the file
    /// stays in the tree until Linux replays the log.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume cannot be initialized.
    pub fn has_tree_log(&self, tree_id: u64) -> Result<bool> {
        Ok(!self.state.log_overlay.logged_items(tree_id).is_empty())
    }

    /// Whether the subvolume `tree_id` belongs in the directory `directory` of
    /// the subvolume `parent`.
    ///
    /// A snapshot does not include the subvolumes below it, but it has their
    /// names. Linux shows an empty directory for such a name.
    ///
    /// The result is also true if the volume does not know the place of the
    /// subvolume.
    ///
    /// # Errors
    ///
    /// Returns an error if the root tree cannot be read.
    pub fn is_subvolume_in(&self, tree_id: u64, parent: u64, directory: u64) -> Result<bool> {
        let references = self.collect_items(
            self.root_tree()?,
            DiskKey::range_start(tree_id, ROOT_BACKREF_KEY),
            DiskKey::range_end(tree_id, ROOT_BACKREF_KEY),
        )?;
        // `btrfs_root_ref` starts with the inode number of the directory.
        Ok(references.is_empty()
            || references.iter().any(|item| {
                item.key.offset == parent
                    && item.data.len() >= 8
                    && le_u64(&item.data, 0) == directory
            }))
    }
}

/// Visits the records of an item. Most items of a tree have none.
fn visit_item(
    tree_id: u64,
    item: ItemRef<'_>,
    generation: u64,
    visit: &mut impl FnMut(BtrfsRecord),
) -> Result<()> {
    match item.key.item_type {
        INODE_ITEM_KEY => visit(BtrfsRecord::Inode {
            object_id: item.key.object_id,
            inode: BtrfsInode::parse(item.key, item.data, generation)?,
        }),
        DIR_INDEX_KEY => {
            let entries = parse_directory_entries(item.key, item.data)?;
            for raw in entries {
                let entry = match raw.location.item_type {
                    INODE_ITEM_KEY => BtrfsEntry {
                        tree_id,
                        object_id: raw.location.object_id,
                        file_type: raw.file_type,
                    },
                    ROOT_ITEM_KEY => BtrfsEntry {
                        tree_id: raw.location.object_id,
                        object_id: FIRST_FREE_OBJECT_ID,
                        file_type: BtrfsFileType::Directory,
                    },
                    _ => return Err(super::validation::malformed_item(item.key)),
                };
                visit(BtrfsRecord::Name {
                    directory: item.key.object_id,
                    entry: BtrfsDirEntry {
                        name: raw.name,
                        entry,
                        trans_id: raw.trans_id,
                    },
                });
            }
        }
        _ => {}
    }
    Ok(())
}
