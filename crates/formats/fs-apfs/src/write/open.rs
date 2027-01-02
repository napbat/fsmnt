//! How a container opens for changes, and what the writer refuses.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{sort_by_key, try_box, try_box_with, try_push};
use fsmnt_parser_core::open_files::OpenFiles;
use fsmnt_parser_core::sync::Locks;

use super::bytes::u64_at;
use super::change::Numbered;
use super::commit::{Checkpoint, EphemeralObject, QueueTree, VolumeBlocks, place};
use super::node::Shape;
use super::record::NameRule;
use super::runs::{Run, RunSet};
use super::space::{Freed, Queue, Space};
use super::{Metadata, Numbers};
use crate::btree::{BtreeNode, BtreeNodeCache};
use crate::checkpoint::{
    Checkpoint as LastCheckpoint, CheckpointMapping, latest_checkpoint, read_block,
};
use crate::checksum::require_valid_block;
use crate::container::{NX_MINIMUM_BLOCK_SIZE, NxFeatures, NxIncompatFeatures, NxSuperblock};
use crate::error::{ApfsError, Result};
use crate::io::{ReadAt, ReadCursor};
use crate::object::{ObjPhys, StorageClass};
use crate::omap::{Omap, OmapFlags};
use crate::reaper::{Reaper, ReaperFlags};
use crate::types::{ObjectType, Oid};
use crate::volume::{ApfsFeatures, ApfsFsFlags, ApfsIncompatFeatures, ApfsSuperblock};

/// The high bit of the sizes of the checkpoint areas: they are trees.
const IS_TREE: u32 = 0x8000_0000;

/// Refuses a container with something that the writer does not know.
fn check_container(superblock: &NxSuperblock) -> Result<()> {
    let unsupported = |what| Err(ApfsError::Unsupported(what));
    if superblock.incompatible_features != NxIncompatFeatures::VERSION2 {
        return unsupported("a change of a Fusion drive or of an old container");
    }
    if superblock.readonly_compatible_features != 0
        || !superblock
            .features
            .difference(NxFeatures::DEFRAG)
            .is_empty()
    {
        return unsupported("a change of a container with an unknown feature");
    }
    let areas = [&superblock.xp_desc, &superblock.xp_data];
    if areas.iter().any(|area| area.blocks & IS_TREE != 0) {
        return unsupported("a change of a container with fragmented checkpoints");
    }
    Ok(())
}

/// Refuses a volume with something that the writer does not know.
fn check_volume(volume: &ApfsSuperblock, block: &[u8]) -> Result<()> {
    let unsupported = |what| Err(ApfsError::Unsupported(what));
    if volume.is_encrypted() || !volume.flags.contains(ApfsFsFlags::UNENCRYPTED) {
        return unsupported("a change of an encrypted volume");
    }
    let known = ApfsIncompatFeatures::CASE_INSENSITIVE
        | ApfsIncompatFeatures::NORMALIZATION_INSENSITIVE
        | ApfsIncompatFeatures::DATALESS_SNAPS;
    if volume.is_sealed() || !volume.incompatible_features.difference(known).is_empty() {
        return unsupported("a change of a sealed volume or of one with an unknown feature");
    }
    let optional =
        ApfsFeatures::HARDLINK_MAP_RECORDS | ApfsFeatures::DEFRAG | ApfsFeatures::STRICTATIME;
    if volume.readonly_compatible_features != 0
        || !volume.features.difference(optional).is_empty()
        || !volume.features.contains(ApfsFeatures::HARDLINK_MAP_RECORDS)
    {
        return unsupported("a change of a volume with an unknown feature");
    }
    // A revert to a snapshot, or a change of the keys, is not complete.
    let pending = [REVERT, REVERT + 8, ROLLING];
    if pending
        .iter()
        .any(|&offset| u64_at(block, offset).is_ok_and(|value| value != 0))
    {
        return unsupported("a change of a volume with unfinished work of macOS");
    }
    Ok(())
}

const REVERT: usize = 160;
const ROLLING: usize = 976;

/// What the superblock of the volume and its object map say.
struct OpenVolume {
    blocks: VolumeBlocks,
    numbers: Numbers,
    snapshot: u64,
    catalog: u64,
    names: NameRule,
}

/// Finds the last checkpoint, and whether the container was closed. Like the other steps of an open, this is not inline: their
/// values must not be on the stack at the same time.
#[inline(never)]
fn read_checkpoint<S: ReadAt>(
    source: &S,
    accepts_unclosed: bool,
) -> Result<(Box<LastCheckpoint>, bool)> {
    let mut cursor = ReadCursor::new(source);
    let first = NxSuperblock::parse(&read_block(&mut cursor, NX_MINIMUM_BLOCK_SIZE, 0)?)?;
    let checkpoint = try_box(latest_checkpoint(&mut cursor, &first)?)?;
    check_container(&checkpoint.superblock)?;
    let is_closed = first.xid == checkpoint.superblock.xid;
    if !is_closed && !accepts_unclosed {
        return Err(ApfsError::NotClosed);
    }
    Ok((checkpoint, is_closed))
}

/// Parses an object map that the writer can change.
#[inline(never)]
fn parse_map(block: &[u8]) -> Result<Box<Omap>> {
    let map = try_box(Omap::parse(block)?)?;
    if map.flags.difference(OmapFlags::MANUALLY_MANAGED).is_empty() {
        Ok(map)
    } else {
        Err(ApfsError::Unsupported("a change of an encrypted volume"))
    }
}

#[inline(never)]
fn find_volume<S: ReadAt>(
    reader: &Blocks<'_, S>,
    superblock: &NxSuperblock,
    map: &Omap,
    oid: Oid,
) -> Result<u64> {
    let mut cursor = ReadCursor::new(reader.source);
    map.resolve(&mut cursor, reader.block_size, oid, superblock.xid)?
        .and_then(|found| found.paddr.as_block())
        .ok_or(ApfsError::NotFound {
            what: "volume superblock mapping",
        })
}

#[inline(never)]
fn read_volume<S: ReadAt>(
    reader: &Blocks<'_, S>,
    superblock: &NxSuperblock,
    index: usize,
) -> Result<Box<OpenVolume>> {
    let container_map_place = superblock.omap_oid.0;
    let container_map = reader.read(container_map_place)?;
    let map = parse_map(&container_map)?;
    let oid = *superblock
        .fs_oids
        .get(index)
        .ok_or(ApfsError::NotFound { what: "volume" })?;
    let place = find_volume(reader, superblock, &map, oid)?;
    let block = reader.read(place)?;
    let volume = try_box(ApfsSuperblock::parse(&block)?)?;
    check_volume(&volume, &block)?;
    let map_place = volume.omap_oid.0;
    let volume_map = reader.read(map_place)?;
    let own_map = parse_map(&volume_map)?;

    let number = |offset| u64_at(&block, offset);
    let numbers = Numbers {
        extents: volume.extentref_tree_oid.0,
        volume_map: own_map.tree_oid.0,
        container_map: map.tree_oid.0,
        next_oid: superblock.next_oid.0,
        next_object: number(place::NEXT_OBJECT)?,
        files: volume.num_files,
        directories: volume.num_directories,
        links: volume.num_symlinks,
        others: volume.num_other_fsobjects,
        blocks: number(place::BLOCKS)?,
        taken: number(place::TAKEN)?,
        freed: number(place::TAKEN + 8)?,
        time: volume.last_mod_time,
    };
    let folds_case = volume.is_case_insensitive();
    Ok(try_box(OpenVolume {
        numbers,
        snapshot: own_map.most_recent_snap.0,
        catalog: volume.root_tree_oid.0,
        names: NameRule {
            is_hashed: folds_case || volume.is_normalization_insensitive(),
            folds_case,
        },
        blocks: VolumeBlocks {
            oid: oid.0,
            place,
            superblock: block,
            map_place,
            map: volume_map,
            container_map_place,
            container_map,
        },
    })?)
}

/// Reads the objects of the checkpoint: the space manager, its queues and the others.
#[inline(never)]
fn read_objects<S: ReadAt>(
    reader: &Blocks<'_, S>,
    last: &LastCheckpoint,
    volume: VolumeBlocks,
) -> Result<(Box<Space>, Box<Checkpoint>)> {
    let superblock = &last.superblock;
    let mut objects = Vec::new();
    for mapping in &last.mappings {
        try_push(&mut objects, reader.ephemeral(mapping)?)?;
    }
    check_reaper(&objects, superblock.reaper_oid.0)?;
    let manager = take_object(&mut objects, superblock.spaceman_oid.0)?;
    let space = Space::open(reader.source, manager.block, superblock.block_count)?;
    let mut space = try_box(space)?;
    let queues = [
        open_queue(&mut objects, &mut space.pool_queue, superblock.block_size)?,
        open_queue(&mut objects, &mut space.queue, superblock.block_size)?,
    ];
    let bytes = reader.last_superblock(superblock)?;
    let checkpoint = Checkpoint::new(bytes, superblock, volume, objects, queues)?;
    Ok((space, try_box(checkpoint)?))
}

impl Metadata {
    #[inline(never)]
    pub(super) fn open<S: ReadAt>(
        source: &S,
        index: usize,
        accepts_unclosed: bool,
        locks: Locks,
    ) -> Result<Box<Self>> {
        let (last, is_closed) = read_checkpoint(source, accepts_unclosed)?;
        let superblock = &last.superblock;
        let reader = Blocks {
            source,
            block_size: superblock.block_size,
        };
        let OpenVolume {
            blocks,
            numbers,
            snapshot,
            catalog,
            names,
        } = *read_volume(&reader, superblock, index)?;
        let (space, mut checkpoint) = read_objects(&reader, &last, blocks)?;
        checkpoint.is_open = !is_closed;
        let files = OpenFiles::new()?;
        Ok(try_box_with(|| Self {
            block_size: superblock.block_size,
            blocks: superblock.block_count,
            xid: superblock.xid.0 + 1,
            snapshot,
            catalog,
            is_hashed: names.is_hashed,
            names,
            numbers,
            nodes: Numbered::default(),
            places: Numbered::default(),
            space,
            fresh: RunSet::new(),
            reserved: RunSet::new(),
            reserved_runs: 0,
            pending: RunSet::new(),
            held: RunSet::new(),
            cache: BtreeNodeCache::new(),
            checkpoint,
            frozen: None,
            changes: 0,
            files,
            locks,
        })?)
    }
}

struct Blocks<'s, S> {
    source: &'s S,
    block_size: u32,
}

impl<S: ReadAt> Blocks<'_, S> {
    fn read_unchecked(&self, place: u64) -> Result<Vec<u8>> {
        read_block(&mut ReadCursor::new(self.source), self.block_size, place)
    }

    fn read(&self, place: u64) -> Result<Vec<u8>> {
        let block = self.read_unchecked(place)?;
        require_valid_block(&block, place)?;
        Ok(block)
    }

    /// Finds the block of the last superblock in the ring.
    fn last_superblock(&self, superblock: &NxSuperblock) -> Result<Vec<u8>> {
        let base = superblock.xp_desc.base.as_block().unwrap_or(0);
        for index in 0..superblock.xp_desc.blocks {
            let block = self.read_unchecked(base + u64::from(index))?;
            let header = ObjPhys::parse(&block)?;
            if header.object_kind() == ObjectType::NxSuperblock
                && header.xid == superblock.xid.0
                && require_valid_block(&block, 0).is_ok()
            {
                return Ok(block);
            }
        }
        Err(ApfsError::NotFound {
            what: "valid checkpoint",
        })
    }

    fn ephemeral(&self, mapping: &CheckpointMapping) -> Result<EphemeralObject> {
        if mapping.size != self.block_size {
            return Err(ApfsError::Unsupported(
                "a change of a container with large checkpoint objects",
            ));
        }
        let place = mapping.paddr.as_block().ok_or(ApfsError::Malformed {
            structure: "checkpoint_mapping_t",
            reason: "an address is negative",
        })?;
        let block = self.read(place)?;
        let header = ObjPhys::parse(&block)?;
        if header.oid != mapping.oid.0 || header.storage_class() != StorageClass::Ephemeral {
            return Err(ApfsError::Malformed {
                structure: "checkpoint_mapping_t",
                reason: "the object is another one",
            });
        }
        Ok(EphemeralObject {
            kind: mapping.obj_type,
            subtype: mapping.subtype,
            volume: mapping.fs_oid.0,
            oid: mapping.oid.0,
            block,
        })
    }
}

/// The reaper removes large objects in steps. The writer does not go on with that.
fn check_reaper(objects: &[EphemeralObject], oid: u64) -> Result<()> {
    let Some(object) = objects.iter().find(|object| object.oid == oid) else {
        return Err(ApfsError::NotFound { what: "reaper" });
    };
    let reaper = Reaper::parse(&object.block)?;
    let is_busy = reaper.head != 0
        || reaper.tail != 0
        || reaper.current_oid != 0
        || reaper.flags.contains(ReaperFlags::CONTINUE);
    if is_busy {
        return Err(ApfsError::Unsupported(
            "a change of a container with unfinished work of macOS",
        ));
    }
    Ok(())
}

fn take_object(objects: &mut Vec<EphemeralObject>, oid: u64) -> Result<EphemeralObject> {
    let index = objects.iter().position(|object| object.oid == oid);
    let index = index.ok_or(ApfsError::NotFound {
        what: "object of the checkpoint",
    })?;
    Ok(objects.remove(index))
}

/// Reads the entries of a free queue, and takes its nodes out of `objects`.
fn open_queue(
    objects: &mut Vec<EphemeralObject>,
    queue: &mut Queue,
    block_size: u32,
) -> Result<QueueTree> {
    const SUBTYPE: u32 = 9;
    let root = take_object(objects, queue.tree)?;
    let root = BtreeNode::parse(root.block)?;
    let info = root.btree_info()?.ok_or(ApfsError::Malformed {
        structure: "spaceman_free_queue_t",
        reason: "its tree has no root",
    })?;
    let shape = Shape::of(&info, SUBTYPE, block_size as usize)?;
    let mut oids = Vec::new();
    let mut nodes = Vec::new();
    try_push(&mut nodes, root)?;
    while let Some(node) = nodes.pop() {
        for index in 0..node.key_count() {
            if node.is_leaf() {
                let (key, value) = shape.entry(&node, index)?;
                let run = Run {
                    start: u64_at(key, 8)?,
                    length: value.map_or(Ok(1), |value| u64_at(value, 0))?,
                };
                if run.length == 0 || run.start.checked_add(run.length).is_none() {
                    return Err(ApfsError::Malformed {
                        structure: "spaceman_free_queue_entry_t",
                        reason: "the run has no blocks or is too long",
                    });
                }
                let xid = u64_at(key, 0)?;
                try_push(&mut queue.entries, Freed { xid, run })?;
            } else {
                // Each node leaves the list, so a loop cannot happen.
                let oid = shape.link(&node, index)?;
                let child = take_object(objects, oid)?;
                try_push(&mut oids, oid)?;
                try_push(&mut nodes, BtreeNode::parse(child.block)?)?;
            }
        }
    }
    sort_by_key(&mut queue.entries, |entry| (entry.xid, entry.run.start));
    Ok(QueueTree {
        shape,
        info,
        root: queue.tree,
        nodes: oids,
        limit: queue.node_limit.max(1),
    })
}
