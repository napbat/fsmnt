//! Volume bootstrap, tree traversal, path lookup, and logical reads.

mod checksum;
mod device_discovery;
mod global_roots;
mod log;
mod mapping;
mod raid_stripe;
mod recovery;
mod remap;
mod scan;
mod subvolume;
pub(crate) mod validation;

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::chunk::{CHUNK_ITEM_KEY, ChunkMapping, merge_chunk, parse_system_chunks};
use crate::item::{
    BtrfsFileType, BtrfsInode, CHECKSUM_TREE_OBJECT_ID, DIR_INDEX_KEY, DIR_ITEM_KEY,
    DirectoryLookup, FIRST_FREE_OBJECT_ID, FS_TREE_OBJECT_ID, INODE_ITEM_KEY, ROOT_ITEM_KEY,
    ROOT_TREE_DIR_OBJECT_ID, ROOT_TREE_OBJECT_ID, RawDirectoryEntry, RootItem,
    find_directory_entry, name_hash, parse_directory_entries,
};
use crate::tree::{BlockHeader, BlockPointer, Predecessor, TreeBlock, TreeItem, TreeRoot};
use crate::{BtrfsDeviceSource, BtrfsError, BtrfsSuperblock, DiskKey, Result};
pub use device_discovery::BtrfsDeviceIdentity;
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{Spare, try_box, try_push, try_zeroed};
use global_roots::{CachedRoot, GlobalRootState};
use log::LogOverlay;
pub use recovery::BtrfsRecovery;
use recovery::{BootstrapCandidate, bootstrap_candidates};
pub use scan::BtrfsRecord;
use validation::{
    should_replace_root, should_select_primary, validate_devices, validate_tree_identity,
};

pub(crate) struct Device<R> {
    pub(crate) reader: R,
    pub(crate) superblock: Box<BtrfsSuperblock>,
}

/// What a writer needs from an open volume.
pub(crate) struct Parts<R> {
    pub(crate) devices: Vec<Device<R>>,
    pub(crate) chunks: Vec<ChunkMapping>,
    pub(crate) default_tree_id: u64,
}

#[inline(never)]
fn read_device<R: ReadAt>(source: BtrfsDeviceSource<R>) -> Result<Device<R>> {
    let (reader, zoned) = source.into_parts();
    let superblock = if let Some(zoned) = zoned.as_ref() {
        crate::superblock::read_best_zoned_superblock(&reader, zoned)?
    } else {
        crate::superblock::read_best_superblock(&reader)?
    };
    Ok(Device { reader, superblock })
}

/// Stable identifier for an object in one Btrfs filesystem tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BtrfsEntry {
    tree_id: u64,
    object_id: u64,
    file_type: BtrfsFileType,
}

impl BtrfsEntry {
    /// Subvolume or filesystem-tree identifier.
    #[must_use]
    pub const fn tree_id(self) -> u64 {
        self.tree_id
    }

    /// Inode object identifier within the tree.
    #[must_use]
    pub const fn object_id(self) -> u64 {
        self.object_id
    }

    /// Kind recorded by the directory item.
    ///
    /// The canonical kind is available from [`Btrfs::inode`].
    #[must_use]
    pub const fn file_type(self) -> BtrfsFileType {
        self.file_type
    }
}

/// Named child returned by a Btrfs directory scan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BtrfsDirEntry {
    name: Vec<u8>,
    entry: BtrfsEntry,
    trans_id: u64,
}

impl BtrfsDirEntry {
    /// Byte-exact filename.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// Consume the entry and return its byte-exact filename allocation.
    #[must_use]
    pub fn into_name(self) -> Vec<u8> {
        self.name
    }

    /// Object referenced by this name.
    #[must_use]
    pub const fn entry(&self) -> BtrfsEntry {
        self.entry
    }

    /// Transaction that last updated the directory item.
    #[must_use]
    pub const fn trans_id(&self) -> u64 {
        self.trans_id
    }
}

/// What one request of a volume leaves for the next one.
///
/// Each value comes from the committed trees, which do not change.
#[derive(Default)]
struct VolumeCache {
    roots: Vec<CachedRoot>,
    inode: Option<(BtrfsEntry, BtrfsInode)>,
}

/// The number of subvolume roots that a [`VolumeCache`] keeps.
const CACHED_ROOTS: usize = 32;

/// Opened Btrfs volume backed by one or more devices.
///
/// Opening it validates every available superblock mirror, selects the newest
/// valid generation, and loads the chunk tree, the root tree, a pending tree
/// log and the default subvolume. The volume does not change after that, so
/// many threads can read it at the same time. No lock is held during a read of
/// a device. [`BtrfsMembers`] gives access to the superblocks before that.
pub struct Btrfs<R> {
    /// On the heap, because a move through the stack of a driver costs too much.
    state: Box<VolumeState<R>>,
}

struct VolumeState<R> {
    primary: Device<R>,
    additional: Vec<Device<R>>,
    tree_uuids: Vec<[u8; 16]>,
    chunks: Vec<ChunkMapping>,
    root_tree: Option<TreeRoot>,
    /// The roots that the bootstrap found.
    roots: Vec<CachedRoot>,
    cache: Spare<Box<VolumeCache>>,
    /// Buffers with the size of a tree block.
    node_buffers: Spare<Vec<u8>>,
    raid_stripe_root: Option<TreeRoot>,
    remap_root: Option<TreeRoot>,
    global_roots: GlobalRootState,
    log_overlay: LogOverlay,
    default_tree_id: u64,
    active_generation: u64,
    active_total_bytes: u64,
    recovery: Option<BtrfsRecovery>,
}

impl<R> core::fmt::Debug for Btrfs<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Btrfs")
            .field("default_tree_id", &self.state.default_tree_id)
            .field("active_generation", &self.state.active_generation)
            .field("active_total_bytes", &self.state.active_total_bytes)
            .finish_non_exhaustive()
    }
}

/// The devices of one Btrfs filesystem, with only their superblocks validated.
///
/// The filesystem does not need to be complete yet. Use it to find the missing
/// members, and then [`open`](Self::open) the volume.
pub struct BtrfsMembers<R>(Btrfs<R>);

impl<R> core::fmt::Debug for BtrfsMembers<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BtrfsMembers")
            .field("devices", &(self.0.state.additional.len() + 1))
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> BtrfsMembers<R> {
    /// Selects the best superblock mirror of a single device.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] when no valid superblock mirror is readable.
    pub fn new(reader: R) -> Result<Self> {
        let mut readers = Vec::new();
        try_push(&mut readers, reader)?;
        Self::from_devices(readers)
    }

    /// Takes every raw member of one Btrfs filesystem.
    ///
    /// Device order is irrelevant. The member carrying the newest valid
    /// superblock supplies the authoritative roots. Supplied members must share
    /// an FSID and declared member count and have unique device IDs and UUIDs.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] for duplicate, foreign, unreadable, excessive, or
    /// structurally invalid device members.
    pub fn from_devices(readers: Vec<R>) -> Result<Self> {
        let mut sources = Vec::new();
        sources.try_reserve_exact(readers.len())?;
        sources.extend(readers.into_iter().map(BtrfsDeviceSource::new));
        Self::from_device_sources(sources)
    }

    /// Takes Btrfs members with explicit conventional or zoned source geometry.
    ///
    /// Device order is irrelevant. Each zoned member must include the sparse
    /// two-zone reports for every superblock log pair that fits on that
    /// member. Members are otherwise validated identically to
    /// [`from_devices`](Self::from_devices).
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] for invalid zone geometry, missing or malformed
    /// superblocks, duplicate or foreign members, and inconsistent device
    /// counts.
    pub fn from_device_sources(sources: Vec<BtrfsDeviceSource<R>>) -> Result<Self> {
        let mut devices = Vec::new();
        devices.try_reserve_exact(sources.len())?;
        for source in sources {
            devices.push(read_device(source)?);
        }

        if devices.is_empty() {
            return Err(BtrfsError::NoDevices);
        }
        let mut primary_index = 0;
        for index in 1..devices.len() {
            if should_select_primary(
                &devices[primary_index].superblock,
                &devices[index].superblock,
            ) {
                primary_index = index;
            }
        }
        Self::with_primary(devices, primary_index)
    }

    /// Makes the state of a volume that is not open yet.
    // The large value of the state is then on the stack in this function only.
    #[inline(never)]
    fn with_primary(mut devices: Vec<Device<R>>, primary_index: usize) -> Result<Self> {
        let primary = devices.remove(primary_index);
        let additional = devices;
        validate_devices(&primary, &additional)?;
        let active_generation = primary.superblock.generation();
        let active_total_bytes = primary.superblock.total_bytes();
        let mut tree_uuids = Vec::new();
        tree_uuids.try_reserve_exact(additional.len().saturating_add(1))?;
        tree_uuids.push(*primary.superblock.tree_uuid());
        for device in &additional {
            let uuid = *device.superblock.tree_uuid();
            if !tree_uuids.contains(&uuid) {
                tree_uuids.push(uuid);
            }
        }

        let state = try_box(VolumeState {
            primary,
            additional,
            tree_uuids,
            chunks: Vec::new(),
            root_tree: None,
            roots: Vec::new(),
            cache: Spare::new(),
            node_buffers: Spare::new(),
            raid_stripe_root: None,
            remap_root: None,
            global_roots: GlobalRootState::default(),
            log_overlay: LogOverlay::default(),
            default_tree_id: FS_TREE_OBJECT_ID,
            active_generation,
            active_total_bytes,
            recovery: None,
        })?;
        Ok(Self(Btrfs { state }))
    }

    /// Validated metadata from the selected authoritative superblock mirror.
    #[must_use]
    pub const fn superblock(&self) -> &BtrfsSuperblock {
        self.0.superblock()
    }

    /// Loads the chunk tree, the root tree and the default subvolume.
    ///
    /// Members may be absent when every chunk remains recoverable through its
    /// redundancy profile.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] if logical mapping, a tree block, a root item,
    /// or the default root inode is invalid.
    pub fn open(self) -> Result<Btrfs<R>> {
        let mut volume = self.0;

        let candidates = bootstrap_candidates(volume.superblock())?;
        let mut first_error = None;
        for candidate in candidates {
            volume.prepare_bootstrap(candidate);
            match volume.initialize_from(candidate) {
                Ok(()) => return Ok(volume),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        Err(first_error.unwrap_or(BtrfsError::IntegerOverflow))
    }
}

impl<R: ReadAt> Btrfs<R> {
    /// Open a single-device Btrfs volume.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`BtrfsMembers::new`] and [`BtrfsMembers::open`].
    pub fn new(reader: R) -> Result<Self> {
        BtrfsMembers::new(reader)?.open()
    }

    /// Open every raw member of one Btrfs filesystem.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`BtrfsMembers::from_devices`] and
    /// [`BtrfsMembers::open`].
    pub fn from_devices(readers: Vec<R>) -> Result<Self> {
        BtrfsMembers::from_devices(readers)?.open()
    }

    /// Open Btrfs members with explicit conventional or zoned source geometry.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`BtrfsMembers::from_device_sources`] and
    /// [`BtrfsMembers::open`].
    pub fn from_device_sources(sources: Vec<BtrfsDeviceSource<R>>) -> Result<Self> {
        BtrfsMembers::from_device_sources(sources)?.open()
    }

    fn initialize_from(&mut self, candidate: BootstrapCandidate) -> Result<()> {
        self.load_chunk_mappings(candidate)?;
        self.validate_chunk_devices()?;

        self.state.root_tree = Some(candidate.root_tree);
        try_push(
            &mut self.state.roots,
            CachedRoot::new(0, candidate.root_tree),
        )?;
        self.validate_direct_remap_root()?;
        self.load_raid_stripe_root()?;
        self.state.log_overlay = if candidate.replay_log {
            self.read_log_overlay()?
        } else {
            LogOverlay::default()
        };
        let global_roots = self.load_global_root_state()?;
        self.state.global_roots = global_roots;

        self.state.default_tree_id = self.find_default_tree_id()?.unwrap_or(FS_TREE_OBJECT_ID);
        let default_root = self.lookup_tree_root(self.state.default_tree_id)?;
        self.inode_from_root(default_root, FIRST_FREE_OBJECT_ID)?;
        // Each read of a file needs the checksum tree.
        for tree_id in [self.state.default_tree_id, CHECKSUM_TREE_OBJECT_ID] {
            if !self
                .state
                .roots
                .iter()
                .any(|cached| cached.root.tree_id == tree_id)
                && let Ok(root) = self.find_tree_root(tree_id)
            {
                try_push(&mut self.state.roots, root)?;
            }
        }
        Ok(())
    }

    fn load_chunk_mappings(&mut self, candidate: BootstrapCandidate) -> Result<()> {
        self.state.chunks = parse_system_chunks(
            self.superblock().system_chunk_array(),
            self.superblock().sector_size(),
            self.superblock().incompat_flags(),
        )?;
        let chunk_items = self.collect_items_raw(
            candidate.chunk_tree,
            DiskKey::range_start(256, CHUNK_ITEM_KEY),
            DiskKey::range_end(256, CHUNK_ITEM_KEY),
        )?;
        let sector_size = self.superblock().sector_size();
        let incompat_flags = self.superblock().incompat_flags();
        for item in chunk_items {
            let mapping =
                ChunkMapping::parse(item.key.offset, &item.data, sector_size, incompat_flags)?;
            merge_chunk(&mut self.state.chunks, mapping)?;
        }
        Ok(())
    }

    fn prepare_bootstrap(&mut self, candidate: BootstrapCandidate) {
        self.state.chunks.clear();
        self.state.root_tree = None;
        self.state.roots.clear();
        self.state.cache = Spare::new();
        self.state.raid_stripe_root = None;
        self.state.remap_root = match (
            self.superblock().remap_root(),
            self.superblock().remap_root_level(),
            self.superblock().remap_root_generation(),
        ) {
            (Some(logical), Some(level), Some(generation)) => Some(TreeRoot {
                tree_id: remap::REMAP_TREE_OBJECT_ID,
                logical,
                level,
                expected_generation: Some(generation),
            }),
            _ => None,
        };
        self.state.global_roots = GlobalRootState::default();
        self.state.log_overlay = LogOverlay::default();
        self.state.default_tree_id = FS_TREE_OBJECT_ID;
        self.state.active_generation = candidate.generation;
        self.state.active_total_bytes = candidate.total_bytes;
        self.state.recovery = candidate.recovery;
    }

    /// Validated metadata from the selected authoritative superblock mirror.
    #[must_use]
    pub const fn superblock(&self) -> &BtrfsSuperblock {
        &self.state.primary.superblock
    }

    /// Transaction generation currently exposed by tree traversal.
    ///
    /// This initially matches the selected superblock and changes to the
    /// historical transaction generation if initialization recovers through a
    /// root-backup record.
    #[must_use]
    pub const fn active_generation(&self) -> u64 {
        self.state.active_generation
    }

    /// Historical recovery selected during initialization, if any.
    #[must_use]
    pub const fn recovery(&self) -> Option<BtrfsRecovery> {
        self.state.recovery
    }

    pub(crate) const fn active_total_bytes(&self) -> u64 {
        self.state.active_total_bytes
    }

    /// Shared access to the primary underlying device reader.
    #[must_use]
    pub const fn reader(&self) -> &R {
        &self.state.primary.reader
    }

    /// Consume the volume wrapper and return its primary reader.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.state.primary.reader
    }

    /// Consume the volume wrapper and return every reader, primary first.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::OutOfMemory`] without memory for the vector.
    pub fn into_readers(self) -> Result<Vec<R>> {
        let mut readers = Vec::new();
        readers.try_reserve_exact(self.state.additional.len().saturating_add(1))?;
        readers.push(self.state.primary.reader);
        readers.extend(
            self.state
                .additional
                .into_iter()
                .map(|device| device.reader),
        );
        Ok(readers)
    }

    /// Returns the devices, the newest one first, and the chunks of the volume.
    pub(crate) fn into_parts(self) -> Result<Parts<R>> {
        let state = *self.state;
        let mut devices = Vec::new();
        devices.try_reserve_exact(state.additional.len() + 1)?;
        devices.push(state.primary);
        devices.extend(state.additional);
        Ok(Parts {
            devices,
            chunks: state.chunks,
            default_tree_id: state.default_tree_id,
        })
    }

    /// Root directory of the configured default subvolume.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError`] if the root inode cannot be read.
    pub fn root(&self) -> Result<BtrfsEntry> {
        self.subvolume_root(self.state.default_tree_id)
    }

    /// Resolve one byte-exact child name within a directory.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotADirectory`] for a non-directory parent,
    /// [`BtrfsError::NotFound`] for an absent name, or a parsing/I/O error.
    pub fn lookup(&self, parent: BtrfsEntry, name: &[u8]) -> Result<BtrfsEntry> {
        if !self.file_type(parent)?.is_directory() {
            return Err(BtrfsError::NotADirectory);
        }
        let root = self.lookup_tree_root(parent.tree_id)?;
        let changed = self
            .state
            .log_overlay
            .directory_index_changed(parent.tree_id, parent.object_id);
        let found = if changed {
            self.find_in_range(
                root,
                DiskKey::range_start(parent.object_id, DIR_INDEX_KEY),
                DiskKey::range_end(parent.object_id, DIR_INDEX_KEY),
                name,
            )?
        } else {
            let key = DiskKey {
                object_id: parent.object_id,
                item_type: DIR_ITEM_KEY,
                offset: name_hash(name),
            };
            self.find_in_range(root, key, key, name)?
        };
        self.resolve_directory_location(parent.tree_id, found)
    }

    /// Finds the directory entry `name` in the items from `start` to `end`.
    #[inline(never)]
    fn find_in_range(
        &self,
        root: TreeRoot,
        start: DiskKey,
        end: DiskKey,
        name: &[u8],
    ) -> Result<DirectoryLookup> {
        for item in self.collect_items(root, start, end)? {
            if let Some(found) = find_directory_entry(item.key, &item.data, name)? {
                return Ok(found);
            }
        }
        Err(BtrfsError::NotFound)
    }

    /// Resolve a sequence of byte-exact path components from the default root.
    ///
    /// # Errors
    ///
    /// Returns the first lookup, tree, or I/O error encountered.
    pub fn resolve_path<'component>(
        &self,
        components: impl IntoIterator<Item = &'component [u8]>,
    ) -> Result<BtrfsEntry> {
        let root = self.root()?;
        self.resolve_path_from(root, components)
    }

    /// Read canonical inode metadata.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotFound`] when the inode item is absent, or a
    /// tree/I/O error when it cannot be parsed.
    pub fn inode(&self, entry: BtrfsEntry) -> Result<BtrfsInode> {
        let cached = self.cached(|cache| {
            let (cached_entry, inode) = cache.inode.as_ref()?;
            (*cached_entry == entry).then(|| inode.clone())
        });
        if let Some(inode) = cached {
            return Ok(inode);
        }
        let root = self.lookup_tree_root(entry.tree_id)?;
        let item = self.inode_item(root, entry.object_id)?;
        self.parse_inode(entry, &item)
    }

    #[inline(never)]
    fn file_type(&self, entry: BtrfsEntry) -> Result<BtrfsFileType> {
        Ok(self.inode(entry)?.file_type())
    }

    #[inline(never)]
    fn parse_inode(&self, entry: BtrfsEntry, item: &TreeItem) -> Result<BtrfsInode> {
        let inode = BtrfsInode::parse(item.key, &item.data, self.state.active_generation)?;
        self.update_cache(|cache| cache.inode = Some((entry, inode.clone())));
        Ok(inode)
    }

    /// Enumerate a directory in its stable on-disk index order.
    ///
    /// Subvolume directory entries are followed into their own tree and
    /// represented by that tree's root inode.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotADirectory`] for a non-directory or the first
    /// tree, item, or I/O error encountered.
    pub fn read_dir(&self, directory: BtrfsEntry) -> Result<Vec<BtrfsDirEntry>> {
        if !self.file_type(directory)?.is_directory() {
            return Err(BtrfsError::NotADirectory);
        }
        let root = self.lookup_tree_root(directory.tree_id)?;
        let items = self.collect_items(
            root,
            DiskKey::range_start(directory.object_id, DIR_INDEX_KEY),
            DiskKey::range_end(directory.object_id, DIR_INDEX_KEY),
        )?;
        let mut entries = Vec::new();
        for item in items {
            for raw in parse_directory_entries(item.key, &item.data)? {
                try_push(
                    &mut entries,
                    self.resolve_directory_entry(directory.tree_id, raw)?,
                )?;
            }
        }
        Ok(entries)
    }

    pub(crate) fn collect_items(
        &self,
        root: TreeRoot,
        start: DiskKey,
        end: DiskKey,
    ) -> Result<Vec<TreeItem>> {
        let committed = self.collect_items_raw(root, start, end)?;
        self.state
            .log_overlay
            .overlay_items(root.tree_id, start, end, committed)
    }

    pub(super) fn collect_items_raw(
        &self,
        root: TreeRoot,
        start: DiskKey,
        end: DiskKey,
    ) -> Result<Vec<TreeItem>> {
        let mut items = Vec::new();
        // The keys of a block must increase, and the first key of a child must
        // be the one of its pointer. So no block can come two times.
        let mut pending = Vec::new();
        try_push(&mut pending, BlockPointer::from(root))?;
        while let Some(next) = pending.pop() {
            let block = self.read_tree_block(&next, root.tree_id)?;
            block.collect_range(&start, &end, &mut items, &mut pending)?;
            self.state.node_buffers.put(block.into_data());
        }
        Ok(items)
    }

    pub(crate) fn logged_file_extents(
        &self,
        tree_id: u64,
        object_id: u64,
        request_start: u64,
        request_end: u64,
    ) -> Result<Vec<TreeItem>> {
        self.state
            .log_overlay
            .logged_extents(tree_id, object_id, request_start, request_end)
    }

    /// Finds the item with the largest key that is not after `target`.
    pub(crate) fn find_predecessor(
        &self,
        root: TreeRoot,
        target: DiskKey,
    ) -> Result<Option<TreeItem>> {
        let mut next = BlockPointer::from(root);
        loop {
            let block = self.read_tree_block(&next, root.tree_id)?;
            let step = block.find_predecessor(&target)?;
            self.state.node_buffers.put(block.into_data());
            match step {
                // The level decreases with each step.
                Predecessor::Below(child) => next = child,
                Predecessor::Found(item) => return Ok(item),
            }
        }
    }

    fn read_tree_block(&self, pointer: &BlockPointer, expected_owner: u64) -> Result<TreeBlock> {
        let logical = pointer.logical;
        let node_size = usize::try_from(self.superblock().node_size())
            .map_err(|_| BtrfsError::IntegerOverflow)?;
        let mut data = match self.state.node_buffers.take() {
            Some(data) => data,
            None => try_zeroed(node_size)?,
        };
        let apply_remap = expected_owner != remap::REMAP_TREE_OBJECT_ID;
        let replica_count = self.logical_replica_count(logical, apply_remap)?;
        let mut last_error = None;
        for replica in 0..replica_count {
            let header = self
                .read_logical_exact_from_replica(logical, &mut data, replica, apply_remap)
                .and_then(|()| self.validate_block(pointer, expected_owner, &data));
            match header {
                Ok(header) => return Ok(TreeBlock::new(header, data)),
                Err(error) => last_error = Some(error),
            }
        }
        self.state.node_buffers.put(data);
        Err(last_error.unwrap_or(BtrfsError::MalformedTreeBlock { logical }))
    }

    #[inline(never)]
    fn validate_block(
        &self,
        pointer: &BlockPointer,
        expected_owner: u64,
        data: &[u8],
    ) -> Result<BlockHeader> {
        let superblock = self.superblock();
        let header = BlockHeader::parse(
            data,
            pointer.logical,
            pointer.level,
            &self.state.tree_uuids,
            superblock.checksum_type(),
            superblock.sector_size(),
        )?;
        validate_tree_identity(
            expected_owner,
            pointer.generation,
            pointer.first_key,
            header.owner,
            header.generation,
            header.first_key(data),
            pointer.logical,
        )?;
        Ok(header)
    }

    fn validate_chunk_devices(&self) -> Result<()> {
        for chunk in &self.state.chunks {
            if !chunk.is_readable_with(|stripe| {
                self.device(stripe.device_id, &stripe.device_uuid).is_some()
            }) {
                return Err(BtrfsError::InsufficientDevicesForChunk {
                    logical: chunk.logical,
                });
            }
        }
        for device in &self.state.additional {
            if device.superblock.fsid() != self.state.primary.superblock.fsid()
                && !self.state.chunks.iter().any(|chunk| {
                    chunk.stripes.iter().any(|stripe| {
                        stripe.device_id == device.superblock.device_id()
                            && &stripe.device_uuid == device.superblock.device_uuid()
                    })
                })
            {
                return Err(BtrfsError::ForeignDevice);
            }
        }
        Ok(())
    }

    fn device(&self, device_id: u64, device_uuid: &[u8; 16]) -> Option<&Device<R>> {
        if self.state.primary.superblock.device_id() == device_id
            && self.state.primary.superblock.device_uuid() == device_uuid
        {
            return Some(&self.state.primary);
        }
        self.state.additional.iter().find(|device| {
            device.superblock.device_id() == device_id
                && device.superblock.device_uuid() == device_uuid
        })
    }

    /// Gives a value of the cache, if no other request uses the cache now.
    fn cached<T>(&self, find: impl FnOnce(&VolumeCache) -> Option<T>) -> Option<T> {
        let cache = self.state.cache.take()?;
        let value = find(&cache);
        self.state.cache.put(cache);
        value
    }

    fn update_cache(&self, update: impl FnOnce(&mut VolumeCache)) {
        let cache = self.state.cache.take();
        // Without memory for a cache, the next request reads the value again.
        let Ok(mut cache) = cache.map_or_else(|| try_box(VolumeCache::default()), Ok) else {
            return;
        };
        update(&mut cache);
        self.state.cache.put(cache);
    }

    /// Gives a root that is known, or else calls `read` and keeps its result.
    fn tree_root(
        &self,
        matches: impl Fn(&CachedRoot) -> bool,
        read: impl FnOnce() -> Result<CachedRoot>,
    ) -> Result<TreeRoot> {
        if let Some(known) = self.state.roots.iter().find(|cached| matches(cached)) {
            return Ok(known.root);
        }
        let cached = self.cached(|cache| cache.roots.iter().find(|root| matches(root)).copied());
        if let Some(cached) = cached {
            return Ok(cached.root);
        }
        let found = read()?;
        self.update_cache(|cache| {
            if cache.roots.len() == CACHED_ROOTS {
                cache.roots.remove(0);
            }
            // Without memory, the next request reads the root again.
            let _ = try_push(&mut cache.roots, found);
        });
        Ok(found.root)
    }

    #[inline(never)]
    pub(crate) fn lookup_tree_root(&self, tree_id: u64) -> Result<TreeRoot> {
        self.tree_root(
            |cached| cached.root.tree_id == tree_id,
            || self.find_tree_root(tree_id),
        )
    }

    /// Reads the newest root of a tree from the root tree.
    fn find_tree_root(&self, tree_id: u64) -> Result<CachedRoot> {
        let items = self.collect_items(
            self.root_tree()?,
            DiskKey::range_start(tree_id, ROOT_ITEM_KEY),
            DiskKey::range_end(tree_id, ROOT_ITEM_KEY),
        )?;
        let mut newest = None;
        for item in items {
            let candidate = self.parse_root_item(&item)?;
            if should_replace_root(newest.as_ref(), &candidate) {
                newest = Some(candidate);
            }
        }
        let root_item = newest.ok_or(BtrfsError::TreeRootNotFound { tree_id })?;
        Ok(CachedRoot::from_item(tree_id, &root_item))
    }

    #[inline(never)]
    pub(super) fn lookup_tree_root_exact(&self, tree_id: u64, key_offset: u64) -> Result<TreeRoot> {
        self.tree_root(
            |cached| cached.root.tree_id == tree_id && cached.key_offset == key_offset,
            || {
                let key = DiskKey {
                    object_id: tree_id,
                    item_type: ROOT_ITEM_KEY,
                    offset: key_offset,
                };
                let items = self.collect_items_raw(self.root_tree()?, key, key)?;
                let item = items
                    .first()
                    .ok_or(BtrfsError::TreeRootNotFound { tree_id })?;
                Ok(CachedRoot::from_item(tree_id, &self.parse_root_item(item)?))
            },
        )
    }

    fn root_tree(&self) -> Result<TreeRoot> {
        self.state.root_tree.ok_or(BtrfsError::TreeRootNotFound {
            tree_id: ROOT_TREE_OBJECT_ID,
        })
    }

    fn parse_root_item(&self, item: &TreeItem) -> Result<RootItem> {
        RootItem::parse(
            item.key,
            &item.data,
            self.superblock().sector_size(),
            self.state.active_generation,
        )
    }

    fn inode_from_root(&self, root: TreeRoot, object_id: u64) -> Result<BtrfsInode> {
        let item = self.inode_item(root, object_id)?;
        BtrfsInode::parse(item.key, &item.data, self.state.active_generation)
    }

    fn inode_item(&self, root: TreeRoot, object_id: u64) -> Result<TreeItem> {
        let key = DiskKey {
            object_id,
            item_type: INODE_ITEM_KEY,
            offset: 0,
        };
        self.collect_items(root, key, key)?
            .into_iter()
            .next()
            .ok_or(BtrfsError::NotFound)
    }

    fn find_default_tree_id(&self) -> Result<Option<u64>> {
        let items = self.collect_items(
            self.root_tree()?,
            DiskKey::range_start(ROOT_TREE_DIR_OBJECT_ID, DIR_ITEM_KEY),
            DiskKey::range_end(ROOT_TREE_DIR_OBJECT_ID, DIR_ITEM_KEY),
        )?;
        for item in items {
            for entry in parse_directory_entries(item.key, &item.data)? {
                if entry.name == b"default" && entry.location.item_type == ROOT_ITEM_KEY {
                    return Ok(Some(entry.location.object_id));
                }
            }
        }
        Ok(None)
    }

    fn resolve_directory_entry(
        &self,
        parent_tree_id: u64,
        raw: RawDirectoryEntry,
    ) -> Result<BtrfsDirEntry> {
        let entry = self.resolve_directory_location(
            parent_tree_id,
            DirectoryLookup {
                location: raw.location,
                file_type: raw.file_type,
            },
        )?;
        Ok(BtrfsDirEntry {
            name: raw.name,
            entry,
            trans_id: raw.trans_id,
        })
    }

    fn resolve_directory_location(
        &self,
        parent_tree_id: u64,
        raw: DirectoryLookup,
    ) -> Result<BtrfsEntry> {
        let entry = match raw.location.item_type {
            INODE_ITEM_KEY => BtrfsEntry {
                tree_id: parent_tree_id,
                object_id: raw.location.object_id,
                file_type: raw.file_type,
            },
            ROOT_ITEM_KEY => {
                self.lookup_tree_root(raw.location.object_id)?;
                BtrfsEntry {
                    tree_id: raw.location.object_id,
                    object_id: FIRST_FREE_OBJECT_ID,
                    file_type: BtrfsFileType::Directory,
                }
            }
            _ => {
                return Err(BtrfsError::MalformedItem {
                    object_id: raw.location.object_id,
                    item_type: raw.location.item_type,
                    offset: raw.location.offset,
                });
            }
        };
        Ok(entry)
    }
}

#[cfg(test)]
mod tests;
