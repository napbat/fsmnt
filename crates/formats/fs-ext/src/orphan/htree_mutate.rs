//! Maintenance of indexed (htree) directories, for the replay of fast
//! commits and for `ExtWriter`.
//!
//! `htree.rs` has the structures on the disk and the way from the root to a
//! leaf. This module changes them. It follows `fs/ext4/namei.c` of the kernel:
//! `ext4_dx_add_entry` (add to a leaf, and split a full index block or add a
//! level), `do_split` (divide a full leaf by hash) and `make_indexed_dir`.
//!
//! A new directory block needs `map_run`, which takes the `Mutator`. So the
//! surgeon holds the `Mutator` in a field.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_collect, try_push, try_to_vec, try_zeroed};

use crate::error::ExtError;
use crate::ext::Ext;
use crate::hash::dx_hash;
#[cfg(test)]
use crate::htree::choose_child;
use crate::htree::{
    DX_ENTRY_SIZE, DX_NODE_COUNT_LIMIT_OFFSET, DX_ROOT_COUNT_LIMIT_OFFSET, DxNode, DxPath,
    DxRootHeader, parse_dx_root_header, probe,
};
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek};
use crate::orphan::mapping::{block_limit, map_run};
use crate::orphan::mutator::{
    CurrentDirInode, DIR_TAIL_SIZE, DirEntryBytes, DirLeafAppendCtx, EntryRef,
    aligned_dir_entry_len, directory_entry_region_end, find_dir_entry, stamp_dir_tail,
    write_dir_entry_at,
};
use crate::orphan::{DirReplayOutcome, Mutator, MutatorError};

/// Result alias for htree surgery; reuses the mutator error type.
type HtreeResult<T> = core::result::Result<T, MutatorError>;

/// Length of the `.` entry.
const DOT_LEN: u16 = 12;

/// Htree directory surgeon. Holds the `Ext`, the overlay reader, and the
/// `Mutator` so a leaf split can map the new block.
pub(crate) struct HtreeSurgeon<'ext, 'op, T> {
    ext: &'ext Ext,
    fs: &'op mut T,
    mutator: &'op mut Mutator<'ext>,
}

/// The place of an entry in a directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EntryPlace {
    /// The block of the volume.
    pub(crate) physical: u64,
    /// The offset in the block.
    pub(crate) offset: usize,
    /// The inode that the entry names.
    pub(crate) inode: u32,
}

impl<'ext, 'op, T: Read + Seek> HtreeSurgeon<'ext, 'op, T> {
    pub(crate) fn new(ext: &'ext Ext, fs: &'op mut T, mutator: &'op mut Mutator<'ext>) -> Self {
        Self { ext, fs, mutator }
    }

    /// Adds an entry to an indexed directory.
    ///
    /// Returns `SkippedHtree` if this module does not know the kind of the
    /// index, or if the index has no space for one more leaf.
    pub(crate) fn add_entry(
        &mut self,
        parent_inum: u32,
        child_inum: u32,
        name: &[u8],
        file_type: u8,
    ) -> HtreeResult<DirReplayOutcome> {
        // Each split of an index block makes room in the level below it.
        for _ in 0..=self.max_index_blocks() + 1 {
            let Some((dir, inode)) = self.prepare_parent(parent_inum, name)? else {
                return Ok(DirReplayOutcome::SkippedHtree);
            };
            let Some(path) = self.probe(&inode, name)? else {
                return Ok(DirReplayOutcome::SkippedHtree);
            };
            let ctx = DirLeafAppendCtx {
                parent_inum,
                parent_generation: dir.generation(),
                child_inum,
                name,
                file_type,
            };
            let leaf = self.mutator.resolve_dir_block(self.fs, &dir, path.leaf)?;
            if self.mutator.dir_leaf_append(self.fs, ctx, leaf)? {
                return Ok(DirReplayOutcome::Applied);
            }
            for (level, node) in path.nodes.iter().enumerate() {
                if node.limit() > self.index_limit(level == 0) {
                    return Err(invalid_entry(parent_inum, node.count_limit_offset));
                }
            }
            let with_room = path
                .nodes
                .iter()
                .rposition(|node| node.count() < node.limit());
            match with_room {
                Some(level) if level + 1 == path.nodes.len() => {
                    self.split_leaf_and_insert(&dir, &path, leaf, ctx)?;
                    return Ok(DirReplayOutcome::Applied);
                }
                Some(level) => self.split_index_block(&dir, &path, level + 1)?,
                None if path.nodes.len() < self.max_index_blocks() => {
                    self.add_index_level(&dir, &path)?;
                }
                None => return Ok(DirReplayOutcome::SkippedHtree),
            }
        }
        Err(invalid_entry(parent_inum, 0))
    }

    /// Adds an entry to the leaf for its name. Returns `SkippedHtree` if the leaf
    /// is full or if this module does not know the kind of the index.
    pub(crate) fn add_without_split(
        &mut self,
        entry: EntryRef<'_>,
        file_type: u8,
    ) -> HtreeResult<DirReplayOutcome> {
        let Some((dir, inode)) = self.prepare_parent(entry.parent, entry.name)? else {
            return Ok(DirReplayOutcome::SkippedHtree);
        };
        let Some(path) = self.probe(&inode, entry.name)? else {
            return Ok(DirReplayOutcome::SkippedHtree);
        };
        let ctx = DirLeafAppendCtx {
            parent_inum: entry.parent,
            parent_generation: dir.generation(),
            child_inum: entry.child,
            name: entry.name,
            file_type,
        };
        let leaf = self.mutator.resolve_dir_block(self.fs, &dir, path.leaf)?;
        Ok(if self.mutator.dir_leaf_append(self.fs, ctx, leaf)? {
            DirReplayOutcome::Applied
        } else {
            DirReplayOutcome::SkippedHtree
        })
    }

    /// Finds a name. Returns `None` if the index does not have it.
    pub(crate) fn find_entry(
        &mut self,
        parent_inum: u32,
        name: &[u8],
    ) -> HtreeResult<Option<EntryPlace>> {
        let Some((dir, inode)) = self.prepare_parent(parent_inum, name)? else {
            return Ok(None);
        };
        let Some(mut path) = self.probe(&inode, name)? else {
            return Ok(None);
        };
        loop {
            let physical = self.mutator.resolve_dir_block(self.fs, &dir, path.leaf)?;
            let (bytes, _) = self.mutator.current_block_bytes(self.fs, physical)?;
            let found = find_dir_entry(&bytes, self.ext.has_filetype(), parent_inum, name)?;
            if let Some((offset, inode)) = found {
                return Ok(Some(EntryPlace {
                    physical,
                    offset,
                    inode,
                }));
            }
            let mut view = self.mutator.view(self.fs);
            if !path.next_leaf(self.ext, &mut view, &inode)? {
                return Ok(None);
            }
        }
    }

    /// Removes an entry. An empty leaf stays in the index, as in Linux: each
    /// block of an indexed directory must be in the index.
    pub(crate) fn remove_entry(
        &mut self,
        parent_inum: u32,
        child_inum: u32,
        name: &[u8],
    ) -> HtreeResult<DirReplayOutcome> {
        let Some((dir, inode)) = self.prepare_parent(parent_inum, name)? else {
            return Ok(DirReplayOutcome::SkippedHtree);
        };
        if self.probe(&inode, name)?.is_none() {
            return Ok(DirReplayOutcome::SkippedHtree);
        }
        let Some(place) = self.find_entry(parent_inum, name)? else {
            return Ok(DirReplayOutcome::SkippedTargetMissing);
        };
        if !self.mutator.dir_leaf_remove(
            self.fs,
            parent_inum,
            dir.generation(),
            child_inum,
            name,
            place.physical,
        )? {
            return Ok(DirReplayOutcome::SkippedTargetMissing);
        }
        Ok(DirReplayOutcome::Applied)
    }

    /// Changes a directory with one block of names into an indexed one.
    /// The names move to a new block, and the first block becomes the root.
    pub(crate) fn make_index(&mut self, parent_inum: u32) -> HtreeResult<()> {
        let dir = self.mutator.current_dir_inode(self.fs, parent_inum)?;
        let first = self.mutator.resolve_dir_block(self.fs, &dir, 0)?;
        let (old, _) = self.mutator.current_block_bytes(self.fs, first)?;
        let has_filetype = self.ext.has_filetype();
        let mut entries = collect_leaf_entries(&old, has_filetype, parent_inum)?;
        let is_directory = |entry: Option<&LeafEntry>, name: &[u8]| {
            entry
                .filter(|entry| entry.name == name)
                .map(|entry| entry.inode)
        };
        let (Some(_), Some(parent)) = (
            is_directory(entries.first(), b"."),
            is_directory(entries.get(1), b".."),
        ) else {
            return Err(invalid_entry(parent_inum, 0));
        };
        entries.drain(..2);

        let (logical, physical) = self.append_dir_block(&dir)?;
        let leaf = self.leaf_block(&dir, &entries)?;
        self.mutator
            .put_directory_block(physical, parent_inum, leaf)?;

        let mut root = try_zeroed(old.len())?.into_boxed_slice();
        let file_type = if has_filetype { 2 } else { 0 };
        let rest = u16::try_from(root.len()).map_err(|_| invalid_entry(parent_inum, 0))? - DOT_LEN;
        for (offset, inode, name, length) in [
            (0, parent_inum, &b"."[..], DOT_LEN),
            (usize::from(DOT_LEN), parent, b"..", rest),
        ] {
            let entry = DirEntryBytes {
                inode,
                name,
                file_type,
            };
            write_dir_entry_at(&mut root, offset, entry, length, has_filetype);
        }
        root[0x1C] = self.ext.default_hash_version.min(2);
        root[0x1D] = 8;
        set_entry(&mut root, DX_ROOT_COUNT_LIMIT_OFFSET, 0, 0, logical);
        set_limit(
            &mut root,
            DX_ROOT_COUNT_LIMIT_OFFSET,
            self.index_limit(true),
        );
        self.write_index_block(&dir, first, root, DX_ROOT_COUNT_LIMIT_OFFSET, 1)?;
        self.mutator
            .patch_inode_scratch(self.fs, parent_inum, |inode| {
                let flags = dir.flags() | InodeFlags::INDEX_FL;
                inode[0x20..0x24].copy_from_slice(&flags.bits().to_le_bytes());
                Ok(())
            })
    }

    /// Changes an indexed directory into a linear one. All names stay in their
    /// blocks, and the index blocks become empty.
    pub(crate) fn drop_index(&mut self, parent_inum: u32) -> HtreeResult<()> {
        let dir = self.mutator.current_dir_inode(self.fs, parent_inum)?;
        self.mutator
            .patch_inode_scratch(self.fs, parent_inum, |inode| {
                let flags = dir.flags() - InodeFlags::INDEX_FL;
                inode[0x20..0x24].copy_from_slice(&flags.bits().to_le_bytes());
                Ok(())
            })?;
        let seed = self.ext.checksum_seed();
        if seed.is_none() {
            // An index block already reads as empty entries.
            return Ok(());
        }
        self.mutator.barrier()?;
        let size = self.ext.block_size() as usize;
        let length =
            |used: usize| u16::try_from(size - used).map_err(|_| invalid_entry(parent_inum, used));
        for logical in 0..dir.block_count(self.ext.block_size()) {
            let logical =
                u32::try_from(logical).map_err(|_| ExtError::BlockOutOfRange { block: logical })?;
            let physical = self.mutator.resolve_dir_block(self.fs, &dir, logical)?;
            let (mut block, _) = self.mutator.current_block_bytes(self.fs, physical)?;
            let start = if logical == 0 {
                usize::from(DOT_LEN)
            } else if block[..4] == [0; 4] && block[4..6] == length(0)?.to_le_bytes() {
                0
            } else {
                continue;
            };
            let end = length(start + DIR_TAIL_SIZE)?;
            let name_end = start + if logical == 0 { DOT_LEN.into() } else { 8 };
            block[name_end..].fill(0);
            block[start + 4..start + 6].copy_from_slice(&end.to_le_bytes());
            stamp_dir_tail(seed, parent_inum, dir.generation(), &mut block);
            self.mutator
                .put_directory_block(physical, parent_inum, block)?;
        }
        Ok(())
    }

    /// Validate the parent inode. Returns `None` for an htree directory
    /// whose variant this maintainer does not support (casefold, encrypt,
    /// inline-data, or — defensively — a non-indexed parent). `Err` is
    /// reserved for a genuinely malformed record (an empty or over-long name).
    fn prepare_parent(
        &mut self,
        parent_inum: u32,
        name: &[u8],
    ) -> HtreeResult<Option<(CurrentDirInode, ExtInode<'ext>)>> {
        if name.is_empty() || name.len() > 255 {
            return Err(invalid_entry(parent_inum, 0));
        }
        let bytes = self.mutator.current_inode_bytes(self.fs, parent_inum)?;
        let inode = self.ext.parse_inode(parent_inum, &bytes)?;
        let dir = self.mutator.current_dir_inode(self.fs, parent_inum)?;
        let flags = dir.flags();
        // Casefolded htree maintenance would need the folded name for
        // hashing and leaf comparison; encrypted and inline-data
        // directories are likewise out of scope. Skip rather than abort.
        let unsupported =
            InodeFlags::CASEFOLD_FL | InodeFlags::ENCRYPT_FL | InodeFlags::INLINE_DATA_FL;
        if !flags.contains(InodeFlags::INDEX_FL) || flags.intersects(unsupported) {
            return Ok(None);
        }
        Ok(Some((dir, inode)))
    }

    /// Goes to the leaf for a name. Returns `None` if the hash function is not
    /// known.
    fn probe(&mut self, inode: &ExtInode<'_>, name: &[u8]) -> HtreeResult<Option<DxPath>> {
        let mut view = self.mutator.view(self.fs);
        let root = crate::htree::read_dir_block(self.ext, &mut view, inode, 0)?;
        let version = parse_dx_root(&root, inode.inode_number())?.hash_version;
        let Some(hash) = name_hash(self.ext, version, name) else {
            return Ok(None);
        };
        Ok(Some(probe(self.ext, &mut view, inode, root, hash)?))
    }

    /// The largest number of index blocks on the way to a leaf
    /// (`ext4_dir_htree_level`).
    fn max_index_blocks(&self) -> usize {
        if self.ext.has_largedir() { 3 } else { 2 }
    }

    /// The number of entries that the kernel puts in an index block
    /// (`dx_root_limit` and `dx_node_limit`).
    fn index_limit(&self, is_root: bool) -> usize {
        let header = if is_root {
            DX_ROOT_COUNT_LIMIT_OFFSET
        } else {
            DX_NODE_COUNT_LIMIT_OFFSET
        };
        let tail = if self.ext.checksum_seed().is_some() {
            8
        } else {
            0
        };
        (self.ext.block_size() as usize - header - tail) / DX_ENTRY_SIZE
    }

    /// Divides a full leaf by hash, adds the new entry, and adds the new leaf
    /// to the index. The deepest index block must have room.
    fn split_leaf_and_insert(
        &mut self,
        dir: &CurrentDirInode,
        path: &DxPath,
        leaf: u64,
        ctx: DirLeafAppendCtx<'_>,
    ) -> HtreeResult<()> {
        let parent = path.nodes.last().ok_or(invalid_entry(ctx.parent_inum, 0))?;
        let (bytes, _) = self.mutator.current_block_bytes(self.fs, leaf)?;
        let root = &path.nodes[0].bytes;
        let version = parse_dx_root(root, ctx.parent_inum)?.hash_version;
        let LeafSplit {
            mut low_entries,
            mut high_entries,
            boundary_hash,
        } = self.plan_leaf_split(ctx.parent_inum, version, &bytes)?;
        let new_entry = LeafEntry {
            inode: ctx.child_inum,
            file_type: ctx.file_type,
            name: try_to_vec(ctx.name)?,
            hash: path.hash,
        };
        if path.hash >= boundary_hash & !1 {
            try_push(&mut high_entries, new_entry)?;
        } else {
            try_push(&mut low_entries, new_entry)?;
        }
        let low = self.leaf_block(dir, &low_entries)?;
        let high = self.leaf_block(dir, &high_entries)?;

        let (new_logical, new_physical) = self.append_dir_block(dir)?;
        self.mutator
            .put_directory_block(new_physical, ctx.parent_inum, high)?;
        self.mutator
            .put_directory_block(leaf, ctx.parent_inum, low)?;
        self.insert_dx_entry(dir, parent, boundary_hash, new_logical)
    }

    /// Hash every entry in a full leaf, sort by `(hash, on-disk order)`,
    /// and divide the entries so that both halves have about the same number
    /// of bytes.
    ///
    /// If names with one hash must go to both halves, the lowest bit of the
    /// boundary tells a lookup to go on in the second leaf.
    fn plan_leaf_split(
        &self,
        parent_inum: u32,
        version: u8,
        leaf_bytes: &[u8],
    ) -> HtreeResult<LeafSplit> {
        let mut entries = collect_leaf_entries(leaf_bytes, self.ext.has_filetype(), parent_inum)?;
        for entry in &mut entries {
            entry.hash = name_hash(self.ext, version, &entry.name)
                .ok_or(invalid_entry(parent_inum, 0x1C))?;
        }
        // A sort needs stack for 48 values, and an entry is large.
        let mut order = try_collect((0..entries.len()).map(|index| (entries[index].hash, index)))?;
        order.sort_unstable();
        let mut entries = try_collect(
            order
                .into_iter()
                .map(|(_, index)| core::mem::take(&mut entries[index])),
        )?;
        let sizes: Vec<usize> = try_collect(entries.iter().map(LeafEntry::size))?;
        let total: usize = sizes.iter().sum();
        let mut low = 0;
        let split = (1..entries.len())
            .min_by_key(|&index| {
                low += sizes[index - 1];
                (total - low).abs_diff(low)
            })
            .ok_or(invalid_entry(parent_inum, 0))?;
        let continued = u32::from(entries[split - 1].hash == entries[split].hash);
        let boundary_hash = entries[split].hash | continued;
        let mut high_entries = Vec::new();
        high_entries.try_reserve_exact(entries.len() - split + 1)?;
        high_entries.extend(entries.drain(split..));
        Ok(LeafSplit {
            low_entries: entries,
            high_entries,
            boundary_hash,
        })
    }

    /// Moves the second half of a full index block to a new one. The index
    /// block above it must have room.
    fn split_index_block(
        &mut self,
        dir: &CurrentDirInode,
        path: &DxPath,
        level: usize,
    ) -> HtreeResult<()> {
        let (node, parent) = (&path.nodes[level], &path.nodes[level - 1]);
        let keep = node.count() / 2;
        let boundary = node.hash(keep);
        let physical = self
            .mutator
            .resolve_dir_block(self.fs, dir, node.logical_block)?;
        let (new_logical, new_physical) = self.append_dir_block(dir)?;
        self.write_new_index_block(dir, new_physical, node, keep)?;
        self.write_index_block(
            dir,
            physical,
            try_to_vec(&node.bytes)?.into_boxed_slice(),
            node.count_limit_offset,
            keep,
        )?;
        self.insert_dx_entry(dir, parent, boundary, new_logical)
    }

    /// Moves all entries of a full root to a new index block below it.
    fn add_index_level(&mut self, dir: &CurrentDirInode, path: &DxPath) -> HtreeResult<()> {
        let root = &path.nodes[0];
        let physical = self.mutator.resolve_dir_block(self.fs, dir, 0)?;
        let (new_logical, new_physical) = self.append_dir_block(dir)?;
        self.write_new_index_block(dir, new_physical, root, 0)?;
        let mut bytes = try_to_vec(&root.bytes)?.into_boxed_slice();
        bytes[0x1E] += 1;
        set_entry(
            &mut bytes,
            root.count_limit_offset,
            0,
            root.hash(0),
            new_logical,
        );
        self.write_index_block(dir, physical, bytes, root.count_limit_offset, 1)
    }

    /// Writes the entries of `source` from `first` to a new index block.
    fn write_new_index_block(
        &mut self,
        dir: &CurrentDirInode,
        physical: u64,
        source: &DxNode,
        first: usize,
    ) -> HtreeResult<()> {
        let count = source.count() - first;
        let mut bytes = try_zeroed(source.bytes.len())?.into_boxed_slice();
        // One empty entry covers the block for a system without the index.
        let length = u16::try_from(bytes.len()).map_err(|_| invalid_entry(dir.number(), 0))?;
        bytes[4..6].copy_from_slice(&length.to_le_bytes());
        for index in 0..count {
            set_entry(
                &mut bytes,
                DX_NODE_COUNT_LIMIT_OFFSET,
                index,
                source.hash(first + index),
                source.child(first + index),
            );
        }
        set_limit(
            &mut bytes,
            DX_NODE_COUNT_LIMIT_OFFSET,
            self.index_limit(false),
        );
        self.write_index_block(dir, physical, bytes, DX_NODE_COUNT_LIMIT_OFFSET, count)
    }

    /// Adds an entry to an index block that has room, in the order of the
    /// hashes. It comes after the entry that led to the divided block.
    fn insert_dx_entry(
        &mut self,
        dir: &CurrentDirInode,
        node: &DxNode,
        hash: u32,
        logical: u32,
    ) -> HtreeResult<()> {
        let physical = self
            .mutator
            .resolve_dir_block(self.fs, dir, node.logical_block)?;
        let (count, offset) = (node.count(), node.count_limit_offset);
        let slot = node.chosen_entry + 1;
        let mut bytes = try_to_vec(&node.bytes)?.into_boxed_slice();
        let entry_at = |index| offset + index * DX_ENTRY_SIZE;
        bytes.copy_within(entry_at(slot)..entry_at(count), entry_at(slot + 1));
        set_entry(&mut bytes, offset, slot, hash, logical);
        self.write_index_block(dir, physical, bytes, offset, count + 1)
    }

    /// Stages an index block with `count` entries, and sets its checksum.
    fn write_index_block(
        &mut self,
        dir: &CurrentDirInode,
        physical: u64,
        mut bytes: Box<[u8]>,
        offset: usize,
        count: usize,
    ) -> HtreeResult<()> {
        let count = u16::try_from(count).map_err(|_| invalid_entry(dir.number(), offset))?;
        bytes[offset + 2..offset + 4].copy_from_slice(&count.to_le_bytes());
        seal_index_block(self.ext, dir, &mut bytes, offset);
        self.mutator
            .put_directory_block(physical, dir.number(), bytes)?;
        Ok(())
    }

    /// Adds one block to the end of a directory. Returns its number in the
    /// directory and its number in the volume. The caller writes the block.
    pub(crate) fn append_dir_block(&mut self, dir: &CurrentDirInode) -> HtreeResult<(u32, u64)> {
        // `dir` can be older than the last new block.
        let dir = self.mutator.current_dir_inode(self.fs, dir.number())?;
        let block_size = u64::from(self.ext.block_size());
        let blocks = dir.block_count(self.ext.block_size());
        let new_logical =
            u32::try_from(blocks).map_err(|_| ExtError::BlockOutOfRange { block: blocks })?;
        // The kernel limits a directory to 2 GiB without `largedir`.
        let new_size = dir
            .size()
            .checked_next_multiple_of(block_size)
            .and_then(|size| size.checked_add(block_size))
            .filter(|&size| self.ext.has_largedir() || i32::try_from(size).is_ok())
            .ok_or(ExtError::FileTooLarge)?;
        let goal = match new_logical.checked_sub(1) {
            Some(last) => self.mutator.resolve_dir_block(self.fs, &dir, last)? + 1,
            None => 0,
        };
        let limit = block_limit(dir.flags());
        let (physical, _) = self.mutator.allocate_run(self.fs, goal, 1, limit)?;
        map_run(
            self.ext,
            self.fs,
            self.mutator,
            dir.number(),
            (new_logical, physical, 1),
        )?;
        self.mutator
            .patch_inode_scratch(self.fs, dir.number(), |inode| {
                let size_bytes = new_size.to_le_bytes();
                inode[0x04..0x08].copy_from_slice(&size_bytes[..4]);
                inode[0x6C..0x70].copy_from_slice(&size_bytes[4..]);
                Ok(())
            })?;
        Ok((new_logical, physical))
    }

    /// Makes a directory block with `entries`.
    fn leaf_block(&self, dir: &CurrentDirInode, entries: &[LeafEntry]) -> HtreeResult<Box<[u8]>> {
        directory_block(self.ext, dir.number(), dir.generation(), entries)
    }
}

/// Compute the major hash of a name. Casefolded directories are already
/// filtered out by `prepare_parent`, so the plaintext name is hashed directly.
fn name_hash(ext: &Ext, version: u8, name: &[u8]) -> Option<u32> {
    dx_hash(name, ext.dx_hash_version(version), ext.hash_seed()).map(|hash| hash.major)
}

/// Makes a directory block with `entries` and the checksum.
pub(crate) fn directory_block(
    ext: &Ext,
    inode: u32,
    generation: u32,
    entries: &[LeafEntry],
) -> HtreeResult<Box<[u8]>> {
    let seed = ext.checksum_seed();
    let mut block = try_zeroed(ext.block_size() as usize)?.into_boxed_slice();
    let end = block.len() - if seed.is_some() { DIR_TAIL_SIZE } else { 0 };
    write_leaf_entries(&mut block[..end], entries, ext.has_filetype(), inode)?;
    stamp_dir_tail(seed, inode, generation, &mut block);
    Ok(block)
}

/// Sets the checksum of an index block after a change of its bytes.
pub(crate) fn seal_index_block(ext: &Ext, dir: &CurrentDirInode, bytes: &mut [u8], offset: usize) {
    use fsmnt_parser_core::bytes::le_u16;

    let Some(seed) = ext.checksum_seed() else {
        return;
    };
    let compute = if offset == DX_ROOT_COUNT_LIMIT_OFFSET {
        crate::checksum::compute_dx_root_csum
    } else {
        crate::checksum::compute_dx_node_csum
    };
    let (limit, count) = (le_u16(bytes, offset), le_u16(bytes, offset + 2));
    compute(seed, dir.number(), dir.generation(), bytes, count, limit);
}

/// Writes an entry of an index block. The hash of the first entry is the place
/// of the limit and the count.
fn set_entry(block: &mut [u8], offset: usize, index: usize, hash: u32, child: u32) {
    let entry = &mut block[offset + index * DX_ENTRY_SIZE..][..DX_ENTRY_SIZE];
    entry[..4].copy_from_slice(&hash.to_le_bytes());
    entry[4..].copy_from_slice(&child.to_le_bytes());
}

fn set_limit(block: &mut [u8], offset: usize, limit: usize) {
    let limit = u16::try_from(limit).expect("an index block has less than 8192 entries");
    block[offset..offset + 2].copy_from_slice(&limit.to_le_bytes());
}

/// An entry of a directory block that moves to another one.
#[derive(Clone, Debug, Default)]
pub(crate) struct LeafEntry {
    pub(crate) inode: u32,
    pub(crate) file_type: u8,
    pub(crate) name: Vec<u8>,
    /// Htree major hash; filled in after collection.
    pub(crate) hash: u32,
}

impl LeafEntry {
    /// The bytes that the entry needs.
    fn size(&self) -> usize {
        (8 + self.name.len()).next_multiple_of(4)
    }
}

/// The plan for redistributing a full leaf across two blocks.
struct LeafSplit {
    /// Entries that stay in the original (low-hash) leaf block.
    low_entries: Vec<LeafEntry>,
    /// Entries that move to the newly allocated (high-hash) leaf block.
    high_entries: Vec<LeafEntry>,
    /// `dx_entry` hash for the new (high) block.
    boundary_hash: u32,
}

/// Parses the header of the root, with the depth limit of `largedir`.
fn parse_dx_root(block: &[u8], inode: u32) -> HtreeResult<DxRootHeader> {
    Ok(parse_dx_root_header(block, inode, 3)?)
}

/// Collect every real (`inode != 0`) entry from a linear leaf block,
/// preserving on-disk order. Stops at the `dir_entry_tail` sentinel.
pub(crate) fn collect_leaf_entries(
    block: &[u8],
    has_filetype: bool,
    inode: u32,
) -> HtreeResult<Vec<LeafEntry>> {
    let usable_end = directory_entry_region_end(block);
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset < usable_end {
        if offset + 8 > usable_end {
            return Err(invalid_entry(inode, offset));
        }
        let entry_inode = u32::from_le_bytes(block[offset..offset + 4].try_into().expect("len 4"));
        let rec_len = u16::from_le_bytes(block[offset + 4..offset + 6].try_into().expect("len 4"));
        if rec_len < 8 || rec_len % 4 != 0 {
            return Err(invalid_entry(inode, offset));
        }
        let next = offset
            .checked_add(usize::from(rec_len))
            .ok_or(invalid_entry(inode, offset))?;
        if next > usable_end {
            return Err(invalid_entry(inode, offset));
        }
        let name_len = if has_filetype {
            usize::from(block[offset + 6])
        } else {
            usize::from(u16::from_le_bytes(
                block[offset + 6..offset + 8].try_into().expect("len 4"),
            ))
        };
        if name_len > usize::from(rec_len) - 8 || name_len > 255 {
            return Err(invalid_entry(inode, offset));
        }
        if entry_inode != 0 {
            let file_type = if has_filetype { block[offset + 7] } else { 0 };
            try_push(
                &mut entries,
                LeafEntry {
                    inode: entry_inode,
                    file_type,
                    name: try_to_vec(&block[offset + 8..offset + 8 + name_len])?,
                    hash: 0,
                },
            )?;
        }
        offset = next;
    }
    Ok(entries)
}

/// Write a list of entries densely into `region`. The last entry covers the
/// rest of it.
fn write_leaf_entries(
    region: &mut [u8],
    entries: &[LeafEntry],
    has_filetype: bool,
    inode: u32,
) -> HtreeResult<()> {
    let mut offset = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        let min_len =
            aligned_dir_entry_len(entry.name.len()).ok_or(invalid_entry(inode, offset))?;
        if offset + min_len > region.len() {
            return Err(invalid_entry(inode, offset));
        }
        let rec_len = if idx + 1 == entries.len() {
            region.len() - offset
        } else {
            min_len
        };
        let length = u16::try_from(rec_len).map_err(|_| invalid_entry(inode, offset))?;
        write_dir_entry(region, offset, entry, length, has_filetype);
        offset += rec_len;
    }
    if entries.is_empty() {
        // An empty leaf still needs one spanning empty entry.
        let rec_len = u16::try_from(region.len()).map_err(|_| invalid_entry(inode, 0))?;
        region[4..6].copy_from_slice(&rec_len.to_le_bytes());
    }
    Ok(())
}

/// Write one directory entry's bytes at `offset` with the given `rec_len`.
fn write_dir_entry(
    block: &mut [u8],
    offset: usize,
    entry: &LeafEntry,
    rec_len: u16,
    has_filetype: bool,
) {
    let entry = DirEntryBytes {
        inode: entry.inode,
        name: &entry.name,
        file_type: entry.file_type,
    };
    write_dir_entry_at(block, offset, entry, rec_len, has_filetype);
}

fn invalid_entry(inode: u32, offset: usize) -> MutatorError {
    MutatorError::Ext(ExtError::InvalidDirectoryEntry {
        inode,
        offset: offset as u64,
    })
}

#[cfg(test)]
mod tests;
