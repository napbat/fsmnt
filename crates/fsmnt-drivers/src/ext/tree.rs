//! All files of an ext volume from one pass over its inode tables and one over
//! its directories.

use alloc::vec::Vec;

use fs_ext::{
    ChecksumState, DirectoryBlocks, DirectoryScan, Ext, ExtError, ExtInode, ScannedEntry,
};
use fsmnt_parser_core::io::{Read, ReadAt, ReadCursor, Seek};
use fsmnt_parser_core::memory::{
    OutOfMemory, TryMap, try_collect, try_format, try_push, try_to_vec,
};
use fsmnt_vfs::{FsEntryFlags, FsError, FsResult, FsTree, FsTreeBuilder, Progress, TreeMetadata};
use tracing::debug;

use super::{EXT4_ROOT_INO, Overlay, dir, metadata_of, salvage};
use crate::adapter::{
    AtPath, FormatError, add_to_tree, link_flags, tree_metadata, with_planned_reads,
};

/// The identifier of the root. Each directory has its inode number.
const ROOT: u64 = EXT4_ROOT_INO as u64;
/// The identifier of the salvage directory. No inode has this number.
const SALVAGE: u64 = 1 << 32;
/// The parent of an entry that no directory has. Nothing has this identifier.
const NOWHERE: u64 = u64::MAX;

/// What to do with an inode that no directory has a name for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Nameless {
    /// The checksum is wrong. A table that was never initialized can hold old
    /// data, so only a name proves that the inode exists.
    Ignored,
    /// The filesystem uses the inode for itself.
    System,
    Orphan,
    /// The salvage directory has an entry for it.
    Salvaged,
}

/// What the tree needs from an inode.
struct Node {
    number: u32,
    metadata: TreeMetadata,
    /// Whether the tree has an entry for the inode.
    is_named: bool,
    /// Whether the scan of the directories includes this one.
    is_listed: bool,
    nameless: Nameless,
}

impl Node {
    fn new(ext: &Ext, inode: &ExtInode<'_>, has_salvage: bool) -> Self {
        let number = inode.inode_number();
        let metadata = metadata_of(inode);
        let mut flags = link_flags(inode.is_symlink());
        let is_system = inode.is_ea_inode() || ext.system_inode_name(number).is_some();
        flags.set(FsEntryFlags::SYSTEM_FILE, is_system);
        let nameless = if inode.checksum_state() == ChecksumState::Invalid {
            Nameless::Ignored
        } else if is_system {
            Nameless::System
        } else if has_salvage && (metadata.is_dir || inode.is_regular_file()) {
            Nameless::Salvaged
        } else {
            Nameless::Orphan
        };
        Self {
            number,
            metadata: tree_metadata(u64::from(number), &metadata, flags),
            is_named: false,
            is_listed: false,
            nameless,
        }
    }
}

/// The inodes of the volume.
#[derive(Default)]
struct Nodes {
    /// Sorted by the number.
    scanned: Vec<Node>,
    /// The ones that the scan left out, because they do not look used. But a
    /// directory has a name for them.
    late: TryMap<u32, Node>,
}

impl Nodes {
    fn get_mut(&mut self, number: u32) -> Option<&mut Node> {
        match self
            .scanned
            .binary_search_by_key(&number, |node| node.number)
        {
            Ok(index) => Some(&mut self.scanned[index]),
            Err(_) => self.late.get_mut(&number),
        }
    }
}

/// A name whose inode the scan left out.
struct UnknownEntry {
    directory: u32,
    name: Vec<u8>,
    number: u32,
    file_type: u8,
}

/// Passes the progress of one step on, as a part of the whole.
struct Step<'p> {
    progress: &'p mut dyn Progress,
    /// The parts of the whole before this step, and of this step.
    before: u64,
    share: u64,
    total: u64,
}

impl Progress for Step<'_> {
    fn report(&mut self, done: u64, of: u64) -> bool {
        let part = match u128::from(of) {
            0 => self.share,
            of => {
                let part = u128::from(self.share) * u128::from(done) / of;
                u64::try_from(part).map_or(self.share, |part| part.min(self.share))
            }
        };
        self.progress.report(self.before + part, self.total)
    }
}

struct TreeScan<'e> {
    ext: &'e Ext,
    builder: FsTreeBuilder,
    nodes: Nodes,
    /// The names to add when the scan does not use the reader.
    unknown: Vec<UnknownEntry>,
    /// The directories to read in the next round.
    waiting: Vec<u32>,
    has_salvage: bool,
}

/// Reads all files of the volume.
///
/// # Errors
///
/// Returns an error if `progress` cancels, or if the root directory cannot be
/// read and there is no salvage directory. Other damage counts in
/// [`FsTree::unreadable`].
pub(super) fn read<R: ReadAt>(
    ext: &Ext,
    overlay: &Overlay,
    source: &R,
    has_salvage: bool,
    progress: &mut dyn Progress,
) -> FsResult<FsTree> {
    // Some devices do not tell their length.
    let length = match source.size() {
        Ok(u64::MAX) => ext.size(),
        Ok(length) if length > 0 => length,
        _ => ext.size(),
    };
    let inodes = ext.inode_scan(length).at("/")?;
    let table_bytes = inodes.inode_count() * u64::from(ext.inode_size());
    // Most directories have one block.
    let directory_bytes =
        ext.directory_count().min(inodes.inode_count()) * u64::from(ext.block_size());
    let total = table_bytes + directory_bytes;

    let mut scan = TreeScan {
        ext,
        builder: FsTreeBuilder::new(ROOT),
        nodes: Nodes::default(),
        unknown: Vec::new(),
        waiting: Vec::new(),
        has_salvage,
    };
    let mut directories = ext.directory_scan(length);
    let unreadable = with_planned_reads(source, inodes.ranges(), |reader| -> FsResult<u64> {
        let mut memory = Ok(());
        let mut step = Step {
            progress,
            before: 0,
            share: table_bytes,
            total,
        };
        let unreadable = inodes.for_each(&mut overlay.reader(reader), &mut step, |inode| {
            let mut node = Node::new(ext, &inode, has_salvage);
            if memory.is_err() {
                return;
            }
            if node.metadata.is_dir && node.nameless != Nameless::Ignored {
                node.is_listed = true;
                memory = directories.add(inode);
            }
            if memory.is_ok() {
                memory = try_push(&mut scan.nodes.scanned, node).map_err(ExtError::from);
            }
        });
        memory.at("/")?;
        unreadable.at("/")
    })?;
    scan.builder.add_unreadable(unreadable);
    // The tables are not always in the order of the groups.
    scan.nodes.scanned.sort_unstable_by_key(|node| node.number);
    if scan
        .nodes
        .get_mut(EXT4_ROOT_INO)
        .is_none_or(|root| !root.is_listed)
    {
        try_push(&mut scan.waiting, EXT4_ROOT_INO)?;
    }
    debug!(
        inodes = inodes.inode_count(),
        in_use = scan.nodes.scanned.len(),
        unreadable,
        "read the inode tables"
    );

    let mut share = directory_bytes;
    loop {
        scan.prepare(
            &mut directories,
            &mut overlay.reader(&mut ReadCursor::new(source)),
        )?;
        let blocks = directories
            .locate(&mut overlay.reader(&mut ReadCursor::new(source)))
            .at("/")?;
        let ranges = try_collect(blocks.ranges())?;
        let damaged = with_planned_reads(source, ranges, |reader| {
            let mut step = Step {
                progress,
                before: total - share,
                share,
                total,
            };
            scan.read_names(blocks, &mut overlay.reader(reader), &mut step)
        })?;
        scan.add_damaged(&damaged)?;
        scan.add_unknown(&mut overlay.reader(&mut ReadCursor::new(source)))?;
        if scan.waiting.is_empty() {
            break;
        }
        // Only damage leads to another round.
        share = 0;
        directories = ext.directory_scan(length);
    }
    scan.finish()
}

impl<'e> TreeScan<'e> {
    /// Adds the directories that wait to the scan of this round.
    fn prepare<T: Read + Seek>(
        &mut self,
        directories: &mut DirectoryScan<'e>,
        reader: &mut T,
    ) -> FsResult<()> {
        for number in core::mem::take(&mut self.waiting) {
            match self.ext.inode(reader, number) {
                Ok(inode) if inode.is_directory() => directories.add(inode).at("/")?,
                Ok(_) => self.add_damaged(&[number])?,
                Err(error)
                    if matches!(error, ExtError::OutOfMemory)
                        || number == EXT4_ROOT_INO && !self.has_salvage =>
                {
                    return Err(error.at("/"));
                }
                Err(_) => self.builder.add_unreadable(1),
            }
        }
        Ok(())
    }

    fn read_names<T: Read + Seek>(
        &mut self,
        blocks: DirectoryBlocks<'_>,
        reader: &mut T,
        progress: &mut dyn Progress,
    ) -> FsResult<Vec<u32>> {
        let mut memory = Ok(());
        let damaged = blocks.for_each(reader, progress, |entry| {
            if memory.is_ok() {
                memory = self.add_entry(entry);
            }
        });
        memory?;
        damaged.at("/")
    }

    fn add_entry(&mut self, entry: ScannedEntry<'_>) -> Result<(), OutOfMemory> {
        // The salvage directory takes the place of a file with its name.
        if self.has_salvage
            && entry.directory == EXT4_ROOT_INO
            && entry.name == salvage::SALVAGE_DIR.as_bytes()
        {
            return Ok(());
        }
        let Some(node) = self.nodes.get_mut(entry.inode_number) else {
            let unknown = UnknownEntry {
                directory: entry.directory,
                name: try_to_vec(entry.name)?,
                number: entry.inode_number,
                file_type: entry.file_type,
            };
            return try_push(&mut self.unknown, unknown);
        };
        let mut metadata = node.metadata;
        if metadata.is_dir {
            if !node.is_listed {
                node.is_listed = true;
                try_push(&mut self.waiting, node.number)?;
            }
        } else {
            metadata.flags.set(FsEntryFlags::HARD_LINK, node.is_named);
        }
        node.is_named = true;
        let number = u64::from(entry.inode_number);
        self.add(number, entry.directory, entry.name, metadata)
    }

    fn add(
        &mut self,
        id: u64,
        directory: u32,
        name: &[u8],
        metadata: TreeMetadata,
    ) -> Result<(), OutOfMemory> {
        let parent = u64::from(directory);
        add_to_tree(&mut self.builder, id, parent, name, metadata)
    }

    /// Counts directories whose content is not complete.
    fn add_damaged(&mut self, directories: &[u32]) -> FsResult<()> {
        if directories.contains(&EXT4_ROOT_INO) && !self.has_salvage {
            let error = ExtError::InvalidInode {
                inode: EXT4_ROOT_INO,
                reason: "the root directory is damaged",
            };
            return Err(error.at("/"));
        }
        for _ in directories {
            self.builder.add_unreadable(1);
        }
        Ok(())
    }

    /// Adds the names whose inodes the scan left out, with a read for each
    /// inode.
    fn add_unknown<T: Read + Seek>(&mut self, reader: &mut T) -> FsResult<()> {
        let mut unknown = core::mem::take(&mut self.unknown);
        unknown.sort_unstable_by_key(|entry| entry.number);
        let mut unreadable = None;
        for entry in unknown {
            let number = entry.number;
            if unreadable != Some(number) && self.nodes.get_mut(number).is_none() {
                match self.ext.inode(reader, number) {
                    Ok(inode) => {
                        let node = Node::new(self.ext, &inode, self.has_salvage);
                        self.nodes.late.insert(number, node)?;
                    }
                    Err(ExtError::OutOfMemory) => return Err(FsError::OutOfMemory),
                    Err(_) => unreadable = Some(number),
                }
            }
            if unreadable != Some(number) {
                self.add_entry(ScannedEntry {
                    directory: entry.directory,
                    name: &entry.name,
                    inode_number: number,
                    file_type: entry.file_type,
                })?;
                continue;
            }
            // The entry itself tells at least the kind.
            let is_dir = entry.file_type == dir::EXT4_FT_DIR;
            let flags = link_flags(entry.file_type == dir::EXT4_FT_SYMLINK);
            let metadata = TreeMetadata {
                file_id: Some(u64::from(number)),
                is_dir,
                flags,
                ..TreeMetadata::default()
            };
            self.add(u64::from(number), entry.directory, &entry.name, metadata)?;
            self.builder.add_unreadable(u64::from(is_dir));
        }
        Ok(())
    }

    /// Adds the inodes that no directory has a name for.
    fn finish(mut self) -> FsResult<FsTree> {
        if self.has_salvage {
            self.builder.add(
                SALVAGE,
                ROOT,
                salvage::SALVAGE_DIR,
                TreeMetadata {
                    is_dir: true,
                    ..TreeMetadata::default()
                },
            );
        }
        for node in &self.nodes.scanned {
            if node.is_named || node.number == EXT4_ROOT_INO {
                continue;
            }
            let (parent, name) = match node.nameless {
                Nameless::Ignored => continue,
                Nameless::System => {
                    let name = self
                        .ext
                        .system_inode_name(node.number)
                        .unwrap_or("attribute value");
                    (ROOT, try_format(format_args!("<{name} {}>", node.number))?)
                }
                Nameless::Salvaged => (SALVAGE, salvage::inode_name(node.number)?),
                Nameless::Orphan => (NOWHERE, salvage::inode_name(node.number)?),
            };
            self.builder
                .add(u64::from(node.number), parent, &name, node.metadata);
        }
        self.builder.finish()
    }
}
