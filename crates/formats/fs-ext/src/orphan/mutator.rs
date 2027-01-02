//! Narrow write-side primitives for orphan Level-3 apply, for fast-commit
//! replay and for `ExtWriter`. Policy-free:
//! this module has no visibility into `OrphanPlan`, `OrphanStopReason`,
//! or apply-phase decisions. It owns scratch state (per-block patches,
//! per-group tallies, sb-host scratch) and the dangerous accounting
//! (bigalloc-aware allocation freeing, bitmap math, checksum recompute).
//!
//! See `docs/superpowers/specs/2026-04-24-fs-ext-orphan-level3-design.md`
//! §2.5 and §3.
//!
//! Fast-commit link-count note: kernel replay routes link-count updates through
//! ordinary inode mutation/writeback paths. This mutator intentionally uses
//! checked arithmetic instead; underflow/overflow returns
//! `LinkCountChange::{Underflow,Overflow}` for the caller to map to
//! `FastCommitStopReason::LinkCountOverflow` without modifying inode bytes.

use crate::sorted_map::SortedMap;
use crate::sorted_map::SortedSet;
use alloc::boxed::Box;
use alloc::collections::TryReserveError;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{OutOfMemory, try_to_vec, try_zeroed};

use crate::block_group::GroupDescriptor;
use crate::error::ExtError;
use crate::ext::Ext;
use crate::io::{Read, Seek};
use crate::journal::{OverlayReader, OverlaySource};

mod allocation;
mod directory;
mod live;
mod metadata;
mod space;

pub(crate) use directory::{
    DIR_TAIL_SIZE, DirEntryBytes, aligned_dir_entry_len, directory_entry_region_end,
    find_dir_entry, stamp_dir_tail, write_dir_entry_at,
};
use directory::{
    apply_dir_append_slot, apply_dir_remove_slot, find_dir_append_slot, find_dir_remove_slot,
    refresh_dir_tail_checksum, resolve_dir_logical_block, validate_dir_tail_checksum,
};
use live::Live;
pub(crate) use live::{Sealed, Volume};
use metadata::{
    allocation_units_per_group, apply_group_tally, apply_sb_tallies, mark_bitmap_bits,
    project_block_range_to_alloc_units, recompute_block_checksums,
    recompute_group_descriptor_checksums, write_desc_u16, write_desc_u32_split,
};

/// One contiguous physical run owned by an inode.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AllocationRun {
    pub physical_start: u64,
    pub block_len: u32,
    pub kind: AllocationKind,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AllocationKind {
    /// File-data allocation. Participates in bigalloc logical-cluster
    /// overlap detection. `logical_cluster_start` is the file-logical
    /// cluster number of the run's first block.
    Data { logical_cluster_start: u64 },
    /// Inode-owned metadata: extent-tree index/leaf block, indirect
    /// block, xattr block routed through the xattr-block plan, or EA
    /// inode body during cascade-free. No logical-cluster overlap
    /// detection; still uses cluster-granularity bitmap and count
    /// accounting on bigalloc.
    Metadata,
}

#[derive(Debug)]
pub(crate) enum MutatorError {
    Ext(ExtError),
    BigallocClusterOverlap {
        inode: u32,
        cluster: u64,
        first_block: u64,
        second_block: u64,
    },
}

impl From<TryReserveError> for MutatorError {
    fn from(error: TryReserveError) -> Self {
        Self::Ext(error.into())
    }
}

impl From<OutOfMemory> for MutatorError {
    fn from(error: OutOfMemory) -> Self {
        Self::Ext(error.into())
    }
}

impl From<ExtError> for MutatorError {
    fn from(err: ExtError) -> Self {
        Self::Ext(err)
    }
}

impl From<MutatorError> for ExtError {
    fn from(error: MutatorError) -> Self {
        match error {
            MutatorError::Ext(error) => error,
            MutatorError::BigallocClusterOverlap { inode, .. } => {
                Self::InvalidExtentHeader { inode }
            }
        }
    }
}

pub(crate) type MutatorResult<T> = core::result::Result<T, MutatorError>;

#[derive(Debug, Clone, Copy)]
enum BlockClass {
    InodeTable {
        /// Carried for debugging; the actual group is re-derived from the inode
        /// number at checksum-recompute time.
        #[expect(dead_code, reason = "carried for debugging; not needed by finalize")]
        group: u32,
    },
    XattrBlock,
    ExtentBlock {
        owner_inode: u32,
        owner_generation: u32,
    },
    OrphanFileBlock {
        file_inode: u32,
        file_generation: u32,
    },
    /// A directory block. `parent_inum` is the inode that owns this directory;
    /// required for dir-tail checksum recompute in finalize.
    DirectoryBlock {
        block: u64,
        parent_inum: u32,
    },
    BlockBitmap {
        group: u32,
    },
    InodeBitmap {
        group: u32,
    },
    GroupDescriptor {
        /// Descriptor-block index (group / `desc_per_block`). Used by the
        /// finalize pass to compute the first group in the block; replaces
        /// the META_BG-broken `(gdt_block - gdt_start)` reverse arithmetic.
        desc_block_nr: u32,
    },
    /// Classical ext2/3-style indirect pointer block. No per-block checksum
    /// on ext4 with `METADATA_CSUM` (indirect blocks predate that feature),
    /// so finalize does no checksum recompute for this class.
    IndirectBlock,
    /// A block of a file, which has no checksum.
    FileData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirReplayOutcome {
    Applied,
    SkippedHtree,
    SkippedTargetMissing,
}

fn validate_directory_replay_request(
    ext: &Ext,
    parent_inum: u32,
    child_inum: u32,
    name: &[u8],
) -> MutatorResult<()> {
    if child_inum == 0 || child_inum > ext.inodes_count {
        return Err(MutatorError::Ext(ExtError::InodeOutOfRange {
            inode: child_inum,
        }));
    }
    if name.is_empty() || name.len() > 255 {
        return Err(MutatorError::Ext(ExtError::InvalidDirectoryEntry {
            inode: parent_inum,
            offset: 0,
        }));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkCountChange {
    Applied { from: u16, to: u16 },
    Underflow { from: u16, would_be_delta: i32 },
    Overflow { from: u16, would_be_delta: i32 },
}

/// Parameters for a single linear-leaf directory append. Groups the
/// per-entry fields so `dir_leaf_append` stays within the positional-
/// parameter limit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirLeafAppendCtx<'a> {
    pub parent_inum: u32,
    pub parent_generation: u32,
    pub child_inum: u32,
    pub name: &'a [u8],
    pub file_type: u8,
}

/// An entry of a directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EntryRef<'a> {
    pub(crate) parent: u32,
    pub(crate) child: u32,
    pub(crate) name: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
struct DirAppendSlot {
    /// The entry that gives its unused bytes away, and its new length. An
    /// unused entry goes as a whole.
    donor: Option<(usize, u16)>,
    new_entry_offset: usize,
    new_entry_rec_len: u16,
}

#[derive(Clone, Copy, Debug)]
enum DirRemoveSlot {
    MergeIntoPrev {
        prev_offset: usize,
        current_offset: usize,
        current_rec_len: u16,
    },
    ClearCurrentInode {
        current_offset: usize,
    },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CurrentDirInode {
    number: u32,
    mode: u16,
    flags: crate::inode::InodeFlags,
    size: u64,
    generation: u32,
    i_block: [u8; 60],
}

impl CurrentDirInode {
    /// Inode flags as parsed from the on-disk `i_flags` field.
    pub(crate) fn flags(self) -> crate::inode::InodeFlags {
        self.flags
    }

    /// Inode `i_size` in bytes (lo + hi halves combined).
    pub(crate) fn size(self) -> u64 {
        self.size
    }

    /// Inode `i_generation`.
    pub(crate) fn generation(self) -> u32 {
        self.generation
    }

    /// Inode number.
    pub(crate) fn number(self) -> u32 {
        self.number
    }

    /// Number of directory blocks.
    pub(crate) fn block_count(self, block_size: u32) -> u64 {
        self.size.div_ceil(u64::from(block_size))
    }

    fn parse(inum: u32, inode_bytes: &[u8]) -> MutatorResult<Self> {
        if inode_bytes.len() < 128 {
            return Err(MutatorError::Ext(ExtError::InvalidInode {
                inode: inum,
                reason: "too short",
            }));
        }

        let mode = le_u16(inode_bytes, 0x00);
        let size =
            u64::from(le_u32(inode_bytes, 0x04)) | (u64::from(le_u32(inode_bytes, 0x6C)) << 32);
        let flags = crate::inode::InodeFlags::from_bits_retain(le_u32(inode_bytes, 0x20));
        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&inode_bytes[0x28..0x64]);
        let generation = le_u32(inode_bytes, 0x64);

        Ok(Self {
            number: inum,
            mode,
            flags,
            size,
            generation,
            i_block,
        })
    }

    fn is_directory(self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
}

#[derive(Debug)]
struct ScratchBlock {
    class: BlockClass,
    content: Box<[u8]>,
    /// Inode numbers mutated within this block (`InodeTable` only).
    mutated_inodes: crate::sorted_map::SortedSet<u32>,
}

#[derive(Clone, Copy, Debug, Default)]
struct GroupTally {
    /// Clusters (== blocks on non-bigalloc) freed in this group.
    clusters_freed: u64,
    /// Clusters (== blocks on non-bigalloc) allocated in this group.
    clusters_allocated: u64,
    /// Inodes freed in this group.
    inodes_freed: u32,
    /// Directory-inodes freed in this group (subtracted from `bg_used_dirs_count`).
    dirs_freed: u32,
    /// Inodes allocated in this group.
    inodes_allocated: u32,
    /// Directory-inodes allocated in this group.
    dirs_allocated: u32,
}

/// Orphan-apply scratch. Single instance per apply run; consumed by
/// `finalize`. Callers pass the post-journal overlay to every method
/// that needs to seed scratch from disk.
#[derive(Debug)]
pub(crate) struct Mutator<'a> {
    ext: &'a Ext,
    /// The current descriptors. Those of `ext` are from the time when the volume
    /// was opened.
    groups: &'a [GroupDescriptor],
    blocks: SortedMap<u64, ScratchBlock>,
    group_tallies: SortedMap<u32, GroupTally>,
    initialized_block_groups: SortedSet<u32>,
    /// The block with the superblock before the change. Most changes of a mounted volume
    /// leave it as it is, so they need no copy.
    sb_host: &'a [u8],
    sb_host_scratch: Option<Box<[u8]>>,
    sb_dirty: bool,
    total_clusters_freed: u64,
    total_clusters_allocated: u64,
    total_inodes_freed: u64,
    total_inodes_allocated: u64,
    /// The state that only a writer needs. A replay has none.
    live: Option<Live<'a>>,
}

/// Reads through the scratch state come from here, so that they see the
/// changes before `finalize`.
impl OverlaySource for Mutator<'_> {
    fn block_size(&self) -> u32 {
        self.ext.block_size()
    }

    fn sb_host_block(&self) -> u64 {
        self.ext.superblock_host().0
    }

    fn sb_host_block_content(&self) -> &[u8] {
        self.superblock_bytes()
    }

    fn overlay_block(&self, fs_block: u64) -> Option<&[u8]> {
        self.blocks
            .get(&fs_block)
            .map(|scratch| scratch.content.as_ref())
    }
}

impl<'a> Mutator<'a> {
    /// Create a new mutator seeded with the journal's post-replay
    /// sb-host block content. Callers pass in
    /// `journal.sb_host_block_content()` bytes so the sb scratch starts
    /// from the journal-replayed state (`INCOMPAT_RECOVER` cleared, etc.)
    /// rather than the raw image.
    pub(crate) fn new(ext: &'a Ext, journal_sb_host_block: &[u8]) -> MutatorResult<Self> {
        let content = try_to_vec(journal_sb_host_block)?.into_boxed_slice();
        Ok(Self::with_superblock(ext, &[], Some(content)))
    }

    fn with_superblock(
        ext: &'a Ext,
        sb_host: &'a [u8],
        sb_host_scratch: Option<Box<[u8]>>,
    ) -> Self {
        Self {
            ext,
            groups: &ext.group_descs,
            blocks: SortedMap::new(),
            group_tallies: SortedMap::new(),
            initialized_block_groups: SortedSet::new(),
            sb_host,
            sb_host_scratch,
            sb_dirty: false,
            total_clusters_freed: 0,
            total_clusters_allocated: 0,
            total_inodes_freed: 0,
            total_inodes_allocated: 0,
            live: None,
        }
    }

    /// A reader over `fs` that returns the scratch state where there is one.
    pub(crate) fn view<'r, 'm, T: Read + Seek>(
        &'m self,
        fs: &'r mut T,
    ) -> OverlayReader<'r, 'm, T, Self> {
        OverlayReader::new(fs, self)
    }

    /// The current content of the block that has the superblock.
    pub(crate) fn superblock_bytes(&self) -> &[u8] {
        self.sb_host_scratch.as_deref().unwrap_or(self.sb_host)
    }

    fn superblock_scratch(&mut self) -> MutatorResult<&mut [u8]> {
        let content = match self.sb_host_scratch.take() {
            Some(content) => content,
            None => try_to_vec(self.sb_host)?.into_boxed_slice(),
        };
        Ok(self.sb_host_scratch.insert(content))
    }

    /// Blocks that this mutator allocated, minus the blocks that it freed.
    pub(crate) fn net_blocks(&self) -> i128 {
        let ratio = i128::from(self.ext.blocks_per_cluster.max(1));
        (i128::from(self.total_clusters_allocated) - i128::from(self.total_clusters_freed)) * ratio
    }

    /// Patch the sb-host scratch buffer in place. No overlay read needed —
    /// the scratch is already seeded from the journal's sb-host block at
    /// construction. Used by `apply.rs` for orphan-linkage clears
    /// (`s_last_orphan`, `ORPHAN_PRESENT` bit) and by `finalize` for free-count
    /// tally updates.
    pub(crate) fn patch_superblock_bytes<F>(&mut self, f: F) -> MutatorResult<()>
    where
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        f(self.superblock_scratch()?)?;
        self.sb_dirty = true;
        Ok(())
    }

    /// Seed the scratch for `block_num` from the overlay reader if not
    /// already present. Returns a mutable reference to the now-present
    /// `ScratchBlock`.
    fn seed_block<T: Read + Seek>(
        &mut self,
        overlay: &mut T,
        block_num: u64,
        class: BlockClass,
    ) -> MutatorResult<&mut ScratchBlock> {
        if !self.blocks.contains_key(&block_num) {
            let scratch = self.read_scratch(overlay, block_num, class)?;
            self.blocks.insert(block_num, scratch)?;
        }
        if let Some(live) = &mut self.live {
            live.touch(block_num)?;
        }
        Ok(self.blocks.get_mut(&block_num).expect("just inserted"))
    }

    /// Puts the whole content of a block in the scratch state.
    fn insert_block(
        &mut self,
        block: u64,
        class: BlockClass,
        content: Box<[u8]>,
    ) -> MutatorResult<()> {
        self.blocks.insert(
            block,
            ScratchBlock {
                class,
                content,
                mutated_inodes: SortedSet::new(),
            },
        )?;
        if let Some(live) = &mut self.live {
            live.touch(block)?;
        }
        Ok(())
    }

    /// Stages a block of a file. Its bytes change together with the metadata.
    pub(crate) fn patch_file_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]),
    {
        f(&mut self
            .seed_block(overlay, block, BlockClass::FileData)?
            .content);
        Ok(())
    }

    /// Stages the whole content of a new block of a file.
    pub(crate) fn put_file_block(&mut self, block: u64, content: Box<[u8]>) -> MutatorResult<()> {
        self.insert_block(block, BlockClass::FileData, content)
    }

    /// Stages a new block of zeros for block pointers.
    pub(crate) fn new_indirect_block(&mut self, block: u64) -> MutatorResult<()> {
        let content = try_zeroed(self.ext.block_size as usize)?.into_boxed_slice();
        self.insert_block(block, BlockClass::IndirectBlock, content)
    }

    /// Stages the whole content of a directory block. The caller must have
    /// set its checksum.
    pub(crate) fn put_directory_block(
        &mut self,
        block: u64,
        parent_inum: u32,
        content: Box<[u8]>,
    ) -> MutatorResult<()> {
        let class = BlockClass::DirectoryBlock { block, parent_inum };
        self.insert_block(block, class, content)
    }

    /// Reads `block_num` from the overlay into a new scratch block.
    fn read_scratch<T: Read + Seek>(
        &self,
        overlay: &mut T,
        block_num: u64,
        class: BlockClass,
    ) -> MutatorResult<ScratchBlock> {
        let byte_offset = block_num
            .checked_mul(u64::from(self.ext.block_size()))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange {
                block: block_num,
            }))?;
        let mut content = try_zeroed(self.ext.block_size() as usize)?.into_boxed_slice();
        overlay
            .seek(crate::io::SeekFrom::Start(byte_offset))
            .map_err(ExtError::Io)?;
        overlay.read_exact(&mut content).map_err(ExtError::Io)?;
        Ok(ScratchBlock {
            class,
            content,
            mutated_inodes: SortedSet::new(),
        })
    }

    /// Patch the scratch bytes of inode `inum`. Seeds the containing inode
    /// table block from the overlay on first patch. Records `inum` in the
    /// block's mutated-inodes set so `finalize` can recompute each
    /// mutated inode's checksum.
    pub(crate) fn patch_inode_scratch<T, F>(
        &mut self,
        overlay: &mut T,
        inum: u32,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let (block, offset, size) = self.inode_table_slot(inum)?;
        let class = BlockClass::InodeTable {
            group: self.group_of_inode(inum),
        };
        let scratch = self.seed_block(overlay, block, class)?;
        f(&mut scratch.content[offset..offset + size])?;
        scratch.mutated_inodes.insert(inum)?;
        Ok(())
    }

    /// Whether the change has new content for a block.
    pub(crate) fn has_changed(&self, block: u64) -> bool {
        self.blocks.contains_key(&block)
    }

    /// Stages a new block of attributes.
    pub(crate) fn new_xattr_block(&mut self, block: u64, content: Box<[u8]>) -> MutatorResult<()> {
        self.insert_block(block, BlockClass::XattrBlock, content)
    }

    /// Seed the scratch for `block` from the overlay and apply `f` to the
    /// full block content. Records the block as `XattrBlock` class so
    /// `finalize` can recompute the xattr block checksum.
    pub(crate) fn patch_xattr_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let scratch = self.seed_block(overlay, block, BlockClass::XattrBlock)?;
        f(&mut scratch.content)
    }

    /// Seed the scratch for `block` from the overlay and apply `f` to the
    /// full directory block content. Records the owning directory inode so
    /// `finalize` can recompute the dir-tail checksum.
    pub(crate) fn patch_directory_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        parent_inum: u32,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let scratch = self.seed_block(
            overlay,
            block,
            BlockClass::DirectoryBlock { block, parent_inum },
        )?;
        f(&mut scratch.content)
    }

    /// Loads the parent directory of a replayed entry.
    ///
    /// Returns `None` for an htree directory.
    fn linear_directory<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        parent_inum: u32,
        child_inum: u32,
        name: &[u8],
    ) -> MutatorResult<Option<CurrentDirInode>> {
        validate_directory_replay_request(self.ext, parent_inum, child_inum, name)?;

        let parent = self.current_dir_inode(fs, parent_inum)?;
        if !parent.is_directory() {
            return Err(MutatorError::Ext(ExtError::NotADirectory {
                inode: parent_inum,
            }));
        }

        let parent_flags = parent.flags;
        if parent_flags.contains(crate::inode::InodeFlags::INDEX_FL) {
            return Ok(None);
        }
        if parent_flags.contains(crate::inode::InodeFlags::ENCRYPT_FL) {
            return Err(MutatorError::Ext(ExtError::EncryptedInode {
                inode: parent_inum,
            }));
        }
        if parent_flags.contains(crate::inode::InodeFlags::INLINE_DATA_FL) {
            return Err(MutatorError::Ext(ExtError::InvalidInlineData {
                inode: parent_inum,
            }));
        }
        Ok(Some(parent))
    }

    /// Applies `apply` to the first block of a linear directory where `find`
    /// returns a slot, and refreshes the checksum of the block.
    ///
    /// Returns `false` if no block has a slot.
    fn patch_directory_slot<T: Read + Seek, S>(
        &mut self,
        fs: &mut T,
        parent: &CurrentDirInode,
        find: impl Fn(&[u8]) -> MutatorResult<Option<S>>,
        apply: impl FnOnce(&mut [u8], S) -> MutatorResult<()>,
    ) -> MutatorResult<bool> {
        let parent_inum = parent.number;
        let checksum_seed = self.ext.checksum_seed();
        let blocks = parent.block_count(self.ext.block_size());
        if blocks > self.ext.blocks_count {
            return Err(directory::invalid_dir_entry(parent_inum, 0));
        }
        for logical in 0..blocks {
            let logical = u32::try_from(logical)
                .map_err(|_| MutatorError::Ext(ExtError::BlockOutOfRange { block: logical }))?;
            let physical = self.resolve_dir_block(fs, parent, logical)?;
            let class = BlockClass::DirectoryBlock {
                block: physical,
                parent_inum,
            };
            let loaded = if self.blocks.contains_key(&physical) {
                None
            } else {
                Some(self.read_scratch(fs, physical, class)?)
            };
            let content = &loaded
                .as_ref()
                .unwrap_or_else(|| &self.blocks[&physical])
                .content;
            validate_dir_tail_checksum(checksum_seed, parent_inum, parent.generation, content)?;
            let Some(slot) = find(content)? else {
                continue;
            };

            // Only a block that changes becomes part of the scratch state.
            if let Some(scratch) = loaded {
                self.blocks.insert(physical, scratch)?;
            }
            self.patch_directory_block(fs, physical, parent_inum, |block| {
                apply(block, slot)?;
                refresh_dir_tail_checksum(checksum_seed, parent_inum, parent.generation, block);
                Ok(())
            })?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Append one entry to a linear directory block by splitting the trailing
    /// entry's `rec_len` slack. Htree directories are intentionally skipped until
    /// fast-commit replay grows indexed-directory surgery.
    pub(crate) fn dir_append_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        parent_inum: u32,
        child_inum: u32,
        name: &[u8],
        file_type: u8,
    ) -> MutatorResult<DirReplayOutcome> {
        let Some(parent) = self.linear_directory(fs, parent_inum, child_inum, name)? else {
            return Ok(DirReplayOutcome::SkippedHtree);
        };
        let entry = EntryRef {
            parent: parent_inum,
            child: child_inum,
            name,
        };
        if self.dir_try_append(fs, entry, file_type)? {
            return Ok(DirReplayOutcome::Applied);
        }
        Err(MutatorError::Ext(ExtError::InvalidDirectoryEntry {
            inode: parent_inum,
            offset: parent.size,
        }))
    }

    /// Adds an entry to a block of a linear directory. Returns `false` if no
    /// block has room.
    pub(crate) fn dir_try_append<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        entry: EntryRef<'_>,
        file_type: u8,
    ) -> MutatorResult<bool> {
        let EntryRef {
            parent,
            child,
            name,
        } = entry;
        let Some(directory) = self.linear_directory(fs, parent, child, name)? else {
            return Ok(false);
        };
        let required_len =
            aligned_dir_entry_len(name.len()).ok_or(directory::invalid_dir_entry(parent, 0))?;
        let has_filetype = self.ext.has_filetype();
        self.patch_directory_slot(
            fs,
            &directory,
            |block| find_dir_append_slot(block, has_filetype, parent, required_len),
            |block, slot| {
                apply_dir_append_slot(block, slot, child, name, file_type, has_filetype, parent)
            },
        )
    }

    /// Adds an entry to a part of an inode that holds entries. Returns `false`
    /// if it has no room.
    pub(crate) fn inline_append<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        entry: EntryRef<'_>,
        file_type: u8,
        region: core::ops::Range<usize>,
    ) -> MutatorResult<bool> {
        let EntryRef {
            parent,
            child,
            name,
        } = entry;
        let required_len =
            aligned_dir_entry_len(name.len()).ok_or(directory::invalid_dir_entry(parent, 0))?;
        let has_filetype = self.ext.has_filetype();
        let bytes = self.current_inode_bytes(fs, parent)?;
        let Some(slot) =
            find_dir_append_slot(&bytes[region.clone()], has_filetype, parent, required_len)?
        else {
            return Ok(false);
        };
        self.patch_inode_scratch(fs, parent, |bytes| {
            let entries = &mut bytes[region];
            apply_dir_append_slot(entries, slot, child, name, file_type, has_filetype, parent)
        })?;
        Ok(true)
    }

    /// Removes an entry from a part of an inode that holds entries.
    pub(crate) fn inline_remove<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        entry: EntryRef<'_>,
        region: core::ops::Range<usize>,
    ) -> MutatorResult<bool> {
        let EntryRef {
            parent,
            child,
            name,
        } = entry;
        let bytes = self.current_inode_bytes(fs, parent)?;
        let entries = &bytes[region.clone()];
        let Some(slot) =
            find_dir_remove_slot(entries, self.ext.has_filetype(), parent, child, name)?
        else {
            return Ok(false);
        };
        self.patch_inode_scratch(fs, parent, |bytes| {
            apply_dir_remove_slot(&mut bytes[region], slot, parent)
        })?;
        Ok(true)
    }

    /// Changes the header of an entry in a directory block.
    pub(crate) fn edit_directory_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: u32,
        (block, offset): (u64, usize),
        edit: impl FnOnce(&mut [u8]),
    ) -> MutatorResult<()> {
        let seed = self.ext.checksum_seed();
        let inode = self.current_dir_inode(fs, directory)?;
        let ext = self.ext;
        self.patch_directory_block(fs, block, directory, |bytes| {
            let entry = &mut bytes[offset..];
            // The root of an index has the entry for the parent. Linux can leave
            // a part of an old checksum of names there.
            let is_root = inode.flags.contains(crate::inode::InodeFlags::INDEX_FL)
                && entry[6..10] == [2, entry[7], b'.', b'.'];
            edit(entry);
            if is_root {
                let offset = crate::htree::DX_ROOT_COUNT_LIMIT_OFFSET;
                crate::orphan::htree_mutate::seal_index_block(ext, &inode, bytes, offset);
            } else {
                refresh_dir_tail_checksum(seed, directory, inode.generation, bytes);
            }
            Ok(())
        })
    }

    /// Remove one entry from a linear directory block by merging its `rec_len`
    /// into the preceding entry. Htree directories are intentionally skipped
    /// until fast-commit replay grows indexed-directory surgery.
    pub(crate) fn dir_remove_entry<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        parent_inum: u32,
        child_inum: u32,
        name: &[u8],
    ) -> MutatorResult<DirReplayOutcome> {
        let Some(parent) = self.linear_directory(fs, parent_inum, child_inum, name)? else {
            return Ok(DirReplayOutcome::SkippedHtree);
        };

        let has_filetype = self.ext.has_filetype();
        let applied = self.patch_directory_slot(
            fs,
            &parent,
            |block| find_dir_remove_slot(block, has_filetype, parent_inum, child_inum, name),
            |block, slot| apply_dir_remove_slot(block, slot, parent_inum),
        )?;
        Ok(if applied {
            DirReplayOutcome::Applied
        } else {
            DirReplayOutcome::SkippedTargetMissing
        })
    }

    /// Adjust only `i_links_count` for `inum`, preserving inode checksum
    /// recompute through the inode-scratch patch path.
    pub(crate) fn adjust_inode_links_count<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inum: u32,
        delta: i32,
    ) -> MutatorResult<LinkCountChange> {
        let current_inode = self.current_inode_bytes(fs, inum)?;
        let current = le_u16(&current_inode, 0x1A);
        let next = i64::from(current) + i64::from(delta);
        if next < 0 {
            return Ok(LinkCountChange::Underflow {
                from: current,
                would_be_delta: delta,
            });
        }
        if next > i64::from(u16::MAX) {
            return Ok(LinkCountChange::Overflow {
                from: current,
                would_be_delta: delta,
            });
        }

        let next =
            u16::try_from(next).expect("link-count bounds were checked before converting to u16");
        self.patch_inode_scratch(fs, inum, |inode_bytes| {
            inode_bytes[0x1A..0x1C].copy_from_slice(&next.to_le_bytes());
            Ok(())
        })?;
        Ok(LinkCountChange::Applied {
            from: current,
            to: next,
        })
    }

    /// Seed the scratch for `block` from the overlay and apply `f` to the
    /// full block content. Records owner inode + generation so `finalize`
    /// can recompute the extent-tree block checksum.
    pub(crate) fn patch_extent_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        owner_inode: u32,
        owner_generation: u32,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let seed = self.ext.checksum_seed();
        let scratch = self.seed_block(
            overlay,
            block,
            BlockClass::ExtentBlock {
                owner_inode,
                owner_generation,
            },
        )?;
        f(&mut scratch.content)?;
        // A read through `view` checks the checksum before `finalize` runs.
        if let Some(seed) = seed {
            crate::checksum::store_extent_block_csum(
                seed,
                owner_inode,
                owner_generation,
                &mut scratch.content,
            );
        }
        Ok(())
    }

    /// Seed the scratch for `block` from the overlay and apply `f` to the
    /// full block content. Records file inode + generation so `finalize`
    /// can recompute the orphan-file block checksum.
    pub(crate) fn patch_orphan_file_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        file_inode: u32,
        file_generation: u32,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let scratch = self.seed_block(
            overlay,
            block,
            BlockClass::OrphanFileBlock {
                file_inode,
                file_generation,
            },
        )?;
        f(&mut scratch.content)
    }

    /// Patch a classical ext2/3-style indirect block (pure array of u32 block
    /// pointers — no header, no checksum). Seeds from overlay on first call.
    /// Used by orphan Level-3 truncate to zero freed child-pointer slots in
    /// partially-surviving indirect blocks.
    pub(crate) fn patch_indirect_block<T, F>(
        &mut self,
        overlay: &mut T,
        block: u64,
        f: F,
    ) -> MutatorResult<()>
    where
        T: Read + Seek,
        F: FnOnce(&mut [u8]) -> MutatorResult<()>,
    {
        let scratch = self.seed_block(overlay, block, BlockClass::IndirectBlock)?;
        f(&mut scratch.content)
    }
}

#[cfg(test)]
mod tests;
