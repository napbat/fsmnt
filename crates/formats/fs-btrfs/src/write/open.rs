//! Opens a volume for changes, and refuses one that the writer would damage.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u64;
use fsmnt_parser_core::memory::try_push;

use super::chunks::{BLOCK_GROUP_TREE, DEVICE_TREE, GROUP_ITEM, GROUP_SIZE};
use super::device::{Blocks, Device, Geometry, Volume};
use super::extent::EXTENT_TREE;
use super::free_space::FREE_SPACE_TREE;
use super::space::Group;
use super::state::{Metadata, Root};
use super::superblock::{self, Superblock};
use super::{layout, roots};
use crate::chunk::profile;
use crate::io::{ReadAt, WriteAt};
use crate::item::{CHECKSUM_TREE_OBJECT_ID, CHUNK_TREE_OBJECT_ID, ROOT_TREE_OBJECT_ID};
use crate::tree::BlockPointer;
use crate::volume::Parts;
use crate::{Btrfs, BtrfsError, BtrfsSuperblock, DiskKey, Result};

/// The features that the writer knows, or that need nothing from a writer.
mod features {
    pub(super) const MIXED_BACKREF: u64 = 1;
    pub(super) const MIXED_GROUPS: u64 = 1 << 2;
    pub(super) const EXTENDED_REFERENCES: u64 = 1 << 6;
    pub(super) const RAID56: u64 = 1 << 7;
    pub(super) const SKINNY_METADATA: u64 = 1 << 8;
    pub(super) const NO_HOLES: u64 = 1 << 9;
    /// Also the default subvolume, the compressions, nodes of more than a page, the
    /// second UUID, and RAID1 with more copies.
    pub(super) const INCOMPAT: u64 = MIXED_BACKREF
        | 1 << 1
        | MIXED_GROUPS
        | 1 << 3
        | 1 << 4
        | 1 << 5
        | EXTENDED_REFERENCES
        | RAID56
        | SKINNY_METADATA
        | NO_HOLES
        | 1 << 10
        | 1 << 11;

    pub(super) const FREE_SPACE_TREE: u64 = 1;
    pub(super) const FREE_SPACE_TREE_VALID: u64 = 1 << 1;
    pub(super) const BLOCK_GROUP_TREE: u64 = 1 << 3;
    /// Also the signatures of files. The writer does not change such a file.
    pub(super) const COMPAT_RO: u64 =
        FREE_SPACE_TREE | FREE_SPACE_TREE_VALID | 1 << 2 | BLOCK_GROUP_TREE;

    /// A system found an error in the volume.
    pub(super) const FLAG_ERROR: u64 = 1 << 2;
}

/// Opens a volume for reads, and checks that the writer knows all of it.
#[inline(never)]
pub(super) fn open_checked<R: ReadAt + WriteAt>(devices: Vec<R>) -> Result<Parts<R>> {
    let count = devices.len();
    check_parts(Btrfs::from_devices(devices)?, count)
}

/// Checks the devices, whose number is `count`.
#[inline(never)]
fn check_parts<R: ReadAt + WriteAt>(volume: Btrfs<R>, count: usize) -> Result<Parts<R>> {
    if volume.recovery().is_some() {
        return refuse("its newest trees have damage");
    }
    let superblock = volume.superblock();
    check_superblock(superblock)?;
    if superblock.num_devices() != count as u64 {
        return Err(BtrfsError::DeviceCountMismatch {
            expected: superblock.num_devices(),
            actual: count,
        });
    }
    let parts = volume.into_parts()?;
    for device in &parts.devices {
        if device.superblock.is_seeding() {
            return Err(BtrfsError::SeedDevice);
        }
        // A crash between the superblocks of two devices leaves a difference of one.
        if device.superblock.generation() + 1 < parts.devices[0].superblock.generation() {
            return refuse("a device does not have the last changes");
        }
    }
    for chunk in &parts.chunks {
        let raid56 = chunk.flags & (profile::RAID5 | profile::RAID6);
        if raid56 != 0 {
            return Err(BtrfsError::UnsupportedChunkProfile { profile: raid56 });
        }
    }
    Ok(parts)
}

fn refuse<T>(reason: &'static str) -> Result<T> {
    Err(BtrfsError::NotWritable { reason })
}

fn check_superblock(superblock: &BtrfsSuperblock) -> Result<()> {
    if superblock.is_seeding() {
        return Err(BtrfsError::SeedDevice);
    }
    let flags = superblock.incompat_flags() & !features::INCOMPAT;
    if flags != 0 {
        return Err(BtrfsError::UnsupportedIncompatFeatures { flags });
    }
    let flags = superblock.compat_ro_flags() & !features::COMPAT_RO;
    if flags != 0 {
        return Err(BtrfsError::UnsupportedCompatRoFeatures { flags });
    }
    if superblock.log_root().is_some() {
        return Err(BtrfsError::LogReplayRequired);
    }
    if superblock.incompat_flags() & features::MIXED_BACKREF == 0 {
        return refuse("its references have an old format");
    }
    // The other flags are for volumes that a tool changes or copies now.
    let state = superblock.flags() & !(1 | 1 << 1);
    if state & features::FLAG_ERROR != 0 {
        return refuse("a system found an error in it");
    }
    if state != 0 {
        return refuse("a tool did not finish its work on it");
    }
    Ok(())
}

/// The devices of a volume, and the superblock of each one as it is.
struct Members<R> {
    devices: Vec<Device<R>>,
    copies: Vec<Vec<u8>>,
    newest: Box<BtrfsSuperblock>,
}

#[inline(never)]
fn read_members<R: ReadAt + WriteAt>(devices: Vec<crate::volume::Device<R>>) -> Result<Members<R>> {
    let mut members = Vec::new();
    members.try_reserve_exact(devices.len())?;
    let mut copies = Vec::new();
    let mut newest = None;
    for device in devices {
        let superblock = device.superblock;
        let device = Device {
            reader: device.reader,
            id: superblock.device_id(),
            uuid: *superblock.device_uuid(),
        };
        let bytes = superblock::read_raw(&device, superblock.physical_address())?;
        if device.reader.size()? < superblock::total_bytes(&bytes)? {
            return refuse("a device is smaller than the volume");
        }
        try_push(&mut copies, bytes)?;
        members.push(device);
        newest.get_or_insert(superblock);
    }
    Ok(Members {
        devices: members,
        copies,
        newest: newest.ok_or(BtrfsError::NoDevices)?,
    })
}

fn geometry(superblock: &BtrfsSuperblock) -> Geometry {
    let has = |feature: u64| superblock.incompat_flags() & feature != 0;
    Geometry {
        node_size: superblock.node_size() as usize,
        sector_size: superblock.sector_size() as usize,
        checksum: superblock.checksum_type(),
        fsid: *superblock.tree_uuid(),
        chunk_tree_uuid: [0; 16],
        no_holes: has(features::NO_HOLES),
        skinny_metadata: has(features::SKINNY_METADATA),
        mixed_groups: has(features::MIXED_GROUPS),
        extended_references: has(features::EXTENDED_REFERENCES),
    }
}

/// Makes the state of a volume. `load_roots` and `load_groups` add the rest.
#[inline(never)]
pub(super) fn open_state<R: ReadAt + WriteAt>(
    parts: Parts<R>,
) -> Result<(Volume<R>, Box<Metadata>)> {
    let members = read_members(parts.devices)?;
    let superblock = members.newest;
    let mut volume = Volume::new(members.devices, &parts.chunks, geometry(&superblock))?;
    let (roots, uuid) = read_top_roots(&volume, &superblock)?;
    volume.geometry.chunk_tree_uuid = uuid;
    let metadata = make_metadata(&volume, &superblock, members.copies, roots)?;
    Ok((volume, metadata))
}

/// Reads the roots that the superblock names, and the identity of the chunk tree.
#[inline(never)]
fn read_top_roots(io: &dyn Blocks, superblock: &BtrfsSuperblock) -> Result<(Vec<Root>, [u8; 16])> {
    let read = |tree, logical, level, generation| {
        let pointer = BlockPointer {
            logical,
            level,
            generation: Some(generation),
            first_key: None,
        };
        io.read_block(&pointer, tree)
    };
    let root = read(
        ROOT_TREE_OBJECT_ID,
        superblock.root(),
        superblock.root_level(),
        superblock.generation(),
    )?;
    let chunk = read(
        CHUNK_TREE_OBJECT_ID,
        superblock.chunk_root(),
        superblock.chunk_root_level(),
        superblock.chunk_root_generation(),
    )?;
    let mut roots = Vec::new();
    try_push(&mut roots, roots::root_of(ROOT_TREE_OBJECT_ID, &root))?;
    try_push(&mut roots, roots::root_of(CHUNK_TREE_OBJECT_ID, &chunk))?;
    Ok((roots, layout::chunk_tree_uuid(&chunk)))
}

#[inline(never)]
fn make_metadata(
    io: &dyn Blocks,
    superblock: &BtrfsSuperblock,
    copies: Vec<Vec<u8>>,
    roots: Vec<Root>,
) -> Result<Box<Metadata>> {
    let compat_ro = superblock.compat_ro_flags();
    let needed = features::FREE_SPACE_TREE | features::FREE_SPACE_TREE_VALID;
    let values = Superblock::new(
        copies,
        compat_ro & needed == needed,
        compat_ro & features::BLOCK_GROUP_TREE != 0,
    )?;
    Metadata::new(io.geometry(), superblock.generation() + 1, roots, values)
}

/// Reads the roots that each operation needs.
#[inline(never)]
pub(super) fn load_roots(io: &dyn Blocks, metadata: &mut Metadata, subvolume: u64) -> Result<()> {
    const QUOTA_TREE: u64 = 8;

    let superblock = &metadata.superblock;
    let trees = [
        (EXTENT_TREE, true),
        (DEVICE_TREE, true),
        (CHECKSUM_TREE_OBJECT_ID, true),
        (FREE_SPACE_TREE, superblock.has_free_space_tree),
        (BLOCK_GROUP_TREE, superblock.has_block_group_tree),
        (subvolume, true),
    ];
    for (tree, _) in trees.into_iter().filter(|(_, is_needed)| *is_needed) {
        let root = metadata.view(io).root(tree)?;
        try_push(&mut metadata.roots, root)?;
    }
    metadata.has_quotas = metadata.view(io).read_root(QUOTA_TREE)?.is_some();
    Ok(())
}

/// Makes the groups, and reads the used bytes of each one.
#[inline(never)]
pub(super) fn load_groups(io: &dyn Blocks, metadata: &mut Metadata) -> Result<()> {
    let tree = if metadata.superblock.has_block_group_tree {
        BLOCK_GROUP_TREE
    } else {
        EXTENT_TREE
    };
    let mut count = 0;
    io.visit_chunks(&mut |_| count += 1);
    let mut groups = Vec::new();
    groups.try_reserve_exact(count)?;
    io.visit_chunks(&mut |chunk| groups.push(Group::new(io.geometry(), chunk)));
    metadata.space.groups.try_reserve_exact(count)?;
    let root = metadata.view(io).root(tree)?;
    for mut group in groups {
        let logical = group.logical;
        let key = DiskKey {
            object_id: logical,
            item_type: GROUP_ITEM,
            offset: group.length,
        };
        let found = metadata.view(io).get(&root, key)?;
        let used = found
            .filter(|found| found.data().len() == GROUP_SIZE)
            .map(|found| le_u64(found.data(), 0))
            .filter(|used| *used <= group.length)
            .ok_or(BtrfsError::InvalidBlockGroupItem { logical })?;
        group.use_bytes(used);
        metadata.space.push(group);
    }
    Ok(())
}
