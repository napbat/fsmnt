//! All files of a Btrfs volume from one pass over the tree of each subvolume.

use alloc::vec::Vec;

use fs_btrfs::{Btrfs, BtrfsDirEntry, BtrfsEntry, BtrfsInode, BtrfsRecord};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push};
use fsmnt_vfs::{FsEntryFlags, FsError, FsResult, FsTree, FsTreeBuilder, Progress, TreeMetadata};

use super::metadata_of;
use crate::adapter::{AtPath, add_to_tree, link_flags, tree_metadata};

/// The parent of an entry that no directory has. Nothing has this identifier.
const NOWHERE: u64 = u64::MAX;
/// The identifier of a directory that stays empty.
const EMPTY: u64 = u64::MAX - 1;
/// The inode number that Linux shows for a subvolume that is not there
/// (`BTRFS_EMPTY_SUBVOL_DIR_OBJECTID`).
const EMPTY_SUBVOLUME: u64 = 2;
/// Each subvolume has its own inode numbers. An identifier has the index of
/// the subvolume above the bits of the inode number.
const INODE_BITS: u32 = 40;

/// The identifier of an inode, if the numbers are not too large for one. Btrfs
/// gives out the numbers in sequence.
fn identifier(subvolume: usize, object_id: u64) -> Option<u64> {
    let index = u64::try_from(subvolume).ok()?;
    let fits = object_id >> INODE_BITS == 0 && index < u64::MAX >> INODE_BITS;
    fits.then_some(index << INODE_BITS | object_id)
}

struct Inode {
    object_id: u64,
    metadata: TreeMetadata,
    /// Whether the inode is not deleted.
    has_links: bool,
    is_named: bool,
}

impl Inode {
    fn new(object_id: u64, inode: &BtrfsInode, sector_size: u32) -> Self {
        let metadata = metadata_of(inode, sector_size);
        let flags = link_flags(inode.file_type().is_symbolic_link());
        Self {
            object_id,
            metadata: tree_metadata(object_id, &metadata, flags),
            has_links: inode.link_count() > 0,
            is_named: false,
        }
    }
}

/// The inodes of one subvolume, sorted by the number.
struct Inodes(Vec<Inode>);

impl Inodes {
    fn get_mut(&mut self, object_id: u64) -> Option<&mut Inode> {
        let index = self
            .0
            .binary_search_by_key(&object_id, |inode| inode.object_id)
            .ok()?;
        self.0.get_mut(index)
    }
}

/// The place of a subvolume: the identifier of the directory, and the name.
type Place = (u64, Vec<u8>);

struct TreeScan {
    builder: FsTreeBuilder,
    /// The subvolumes, in the order in which their names came. The first one
    /// has no place.
    subvolumes: Vec<(BtrfsEntry, Option<Place>)>,
    /// The blocks that are done.
    blocks: u64,
}

/// Reads all files from `root` down.
///
/// # Errors
///
/// Returns an error if `progress` cancels, or if the first subvolume cannot be
/// read. Other damage counts in [`FsTree::unreadable`].
pub(super) fn read<R: ReadAt>(
    volume: &Btrfs<R>,
    root: BtrfsEntry,
    progress: &mut dyn Progress,
) -> FsResult<FsTree> {
    let mut scan = TreeScan {
        builder: FsTreeBuilder::new(root.object_id()),
        subvolumes: Vec::new(),
        blocks: 0,
    };
    try_push(&mut scan.subvolumes, (root, None))?;
    let mut index = 0;
    while let Some((root, place)) = scan.subvolumes.get_mut(index) {
        let (root, place) = (*root, place.take());
        match scan.read_subvolume(volume, index, root, place, progress) {
            Err(error)
                if index == 0 || matches!(error, FsError::Cancelled | FsError::OutOfMemory) =>
            {
                return Err(error);
            }
            Err(_) => scan.builder.add_unreadable(1),
            Ok(()) => {}
        }
        index += 1;
    }
    scan.builder.finish()
}

impl TreeScan {
    fn add(
        &mut self,
        id: u64,
        parent: u64,
        name: &[u8],
        metadata: TreeMetadata,
    ) -> Result<(), OutOfMemory> {
        add_to_tree(&mut self.builder, id, parent, name, metadata)
    }

    /// Adds the files of the subvolume with this index, and finds the
    /// subvolumes below it.
    fn read_subvolume<R: ReadAt>(
        &mut self,
        volume: &Btrfs<R>,
        index: usize,
        root: BtrfsEntry,
        place: Option<Place>,
        progress: &mut dyn Progress,
    ) -> FsResult<()> {
        let sector_size = volume.superblock().sector_size();
        let mut inodes = Vec::new();
        let mut names = Vec::new();
        let mut is_short = false;
        let before = self.blocks;
        let result = volume.scan_subvolume(
            root.tree_id(),
            &mut |done: u64, _: u64| {
                self.blocks = before + done;
                progress.report(self.blocks, 0)
            },
            |record| {
                let added = match record {
                    BtrfsRecord::Inode { object_id, inode } => {
                        try_push(&mut inodes, Inode::new(object_id, &inode, sector_size))
                    }
                    BtrfsRecord::Name { directory, entry } => {
                        try_push(&mut names, (directory, entry))
                    }
                };
                is_short |= added.is_err();
            },
        );
        if is_short {
            return Err(FsError::OutOfMemory);
        }
        // The inodes of a tree log come after the other ones.
        inodes.sort_unstable_by_key(|inode| inode.object_id);
        let mut inodes = Inodes(inodes);

        // The entry of a subvolume has the metadata of its root, if the scan
        // found it.
        let mut metadata = directory(root.object_id());
        if let Some(inode) = inodes.get_mut(root.object_id()) {
            inode.is_named = true;
            metadata = inode.metadata;
        }
        if let (Some((parent, name)), Some(id)) = (place, identifier(index, root.object_id())) {
            self.add(id, parent, &name, metadata)?;
        }
        let unreadable = result.at("/")?;
        self.builder.add_unreadable(unreadable);

        for (parent, entry) in names {
            let Some(parent_id) = identifier(index, parent) else {
                self.builder.add_unreadable(1);
                continue;
            };
            if entry.entry().tree_id() == root.tree_id() {
                self.add_file(index, &mut inodes, parent_id, &entry)?;
            } else {
                let belongs_here = volume
                    .is_subvolume_in(entry.entry().tree_id(), root.tree_id(), parent)
                    .unwrap_or(true);
                self.add_subvolume(belongs_here, parent_id, entry)?;
            }
        }
        // A log deletes names, but not the inodes that lose their last one.
        if !volume.has_tree_log(root.tree_id()).unwrap_or(false) {
            self.add_nameless(index, &inodes)?;
        }
        Ok(())
    }

    fn add_file(
        &mut self,
        index: usize,
        inodes: &mut Inodes,
        parent: u64,
        entry: &BtrfsDirEntry,
    ) -> Result<(), OutOfMemory> {
        let target = entry.entry();
        let Some(id) = identifier(index, target.object_id()) else {
            self.builder.add_unreadable(1);
            return Ok(());
        };
        let metadata = if let Some(inode) = inodes.get_mut(target.object_id()) {
            let mut metadata = inode.metadata;
            if !metadata.is_dir {
                metadata.flags.set(FsEntryFlags::HARD_LINK, inode.is_named);
            }
            inode.is_named = true;
            metadata
        } else {
            self.builder.add_unreadable(1);
            TreeMetadata {
                is_dir: target.file_type().is_directory(),
                ..directory(target.object_id())
            }
        };
        self.add(id, parent, entry.name(), metadata)
    }

    fn add_subvolume(
        &mut self,
        belongs_here: bool,
        parent: u64,
        entry: BtrfsDirEntry,
    ) -> Result<(), OutOfMemory> {
        let target = entry.entry();
        // Only damage leads to the same subvolume at two places.
        let is_new = self
            .subvolumes
            .iter()
            .all(|(known, _)| known.tree_id() != target.tree_id());
        if belongs_here && is_new {
            let place = Some((parent, entry.into_name()));
            try_push(&mut self.subvolumes, (target, place))
        } else {
            let metadata = TreeMetadata {
                allocated: Some(0),
                ..directory(EMPTY_SUBVOLUME)
            };
            self.add(EMPTY, parent, entry.name(), metadata)
        }
    }

    /// Adds the files that no directory has a name for.
    fn add_nameless(&mut self, index: usize, inodes: &Inodes) -> Result<(), OutOfMemory> {
        for inode in &inodes.0 {
            if let Some(id) = identifier(index, inode.object_id)
                && inode.has_links
                && !inode.is_named
            {
                let name = try_format(format_args!("inode-{}", inode.object_id))?;
                self.add(id, NOWHERE, name.as_bytes(), inode.metadata)?;
            }
        }
        Ok(())
    }
}

/// A directory that is only known by its name.
fn directory(object_id: u64) -> TreeMetadata {
    TreeMetadata {
        file_id: Some(object_id),
        is_dir: true,
        ..TreeMetadata::default()
    }
}
