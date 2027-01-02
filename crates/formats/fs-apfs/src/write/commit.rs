//! How the next checkpoint gets to the source.
//!
//! 1. With the lock of the metadata, a commit stores the new places in the object maps,
//!    makes the superblock of the volume and the tables of the free space, and takes all
//!    changed blocks. Changes after that belong to the transaction after this one.
//! 2. Without that lock, it writes the blocks. All of them go to places that the last
//!    checkpoint does not use. Then it flushes the source.
//! 3. It writes the superblock of the container, and flushes again.
//!
//! If a write fails, the commit stays. The next one starts with the same writes, because
//! nobody knows whether the source has the superblock.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_push, try_to_vec, try_zeroed};
use spin::Once;

use super::bytes::{put, put_header, seal, u64_at};
use super::change::{Change, Nodes, Numbered, Tree, pair};
use super::node::{Entry, Shape};
use super::space::Freed;
use super::{ApfsWriter, Metadata, Numbers};
use crate::btree::{BtreeInfo, BtreeNode};
use crate::container::NxSuperblock;
use crate::error::{ApfsError, Result};
use crate::io::{ReadAt, WriteAt};
use crate::object::{OBJ_EPHEMERAL, OBJ_PHYSICAL};

const QUEUE_SUBTYPE: u32 = 9;
const ROOT: u32 = OBJ_EPHEMERAL | 2;
const NODE: u32 = OBJ_EPHEMERAL | 3;
const MANAGER: u32 = OBJ_EPHEMERAL | 5;
const MAP: u32 = OBJ_PHYSICAL | 0x0B;
const CHECKPOINT_MAP: u32 = OBJ_PHYSICAL | 0x0C;
const SUPERBLOCK: u32 = OBJ_EPHEMERAL | 1;
const VOLUME: u32 = 0x0D;
/// The last block of the maps of a checkpoint.
const IS_LAST: u32 = 1;
const MAPPING: usize = 40;
/// The flag of a place for an object that is not there any more.
const IS_DELETED: u32 = 1;
const PROGRAM: &[u8] = b"fsmnt";

/// The offsets in the superblocks.
pub(super) mod place {
    // The container.
    pub(super) const NEXT_OID: usize = 88;
    pub(super) const NEXT_XID: usize = 96;
    pub(super) const AREAS: usize = 128;
    pub(super) const CONTAINER_MAP: usize = 160;
    // The volume.
    pub(in crate::write) const BLOCKS: usize = 88;
    pub(super) const VOLUME_MAP: usize = 128;
    pub(super) const EXTENTS: usize = 144;
    pub(in crate::write) const NEXT_OBJECT: usize = 176;
    pub(super) const FILES: usize = 184;
    pub(in crate::write) const TAKEN: usize = 224;
    pub(super) const TIME: usize = 256;
    pub(super) const PROGRAMS: usize = 320;
    // An object map.
    pub(super) const MAP_TREE: usize = 48;
}

/// The programs that the superblock of a volume names, and the bytes for each one.
const PROGRAMS: usize = 8;
const PROGRAM_RECORD: usize = 48;

/// An object that each checkpoint has a copy of.
pub(super) struct EphemeralObject {
    pub(super) kind: u32,
    pub(super) subtype: u32,
    pub(super) volume: u64,
    pub(super) oid: u64,
    pub(super) block: Vec<u8>,
}

/// The tree of a free queue.
pub(super) struct QueueTree {
    pub(super) shape: Shape,
    pub(super) info: BtreeInfo,
    pub(super) root: u64,
    /// The names of the nodes below the root.
    pub(super) nodes: Vec<u64>,
    /// The nodes that the tree can have.
    pub(super) limit: usize,
}

/// The blocks of the volume, and of the object map of the container.
pub(super) struct VolumeBlocks {
    pub(super) oid: u64,
    pub(super) place: u64,
    pub(super) superblock: Vec<u8>,
    pub(super) map_place: u64,
    pub(super) map: Vec<u8>,
    pub(super) container_map_place: u64,
    pub(super) container_map: Vec<u8>,
}

/// A ring of blocks.
#[derive(Clone, Copy)]
struct Ring {
    base: u64,
    blocks: u32,
    next: u32,
    /// The length of the last checkpoint.
    length: u32,
}

impl Ring {
    /// Takes the places for the next checkpoint. The last one must stay.
    fn turn(&mut self, length: usize) -> Result<u32> {
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        if length.saturating_add(self.length) > self.blocks {
            return Err(ApfsError::NoSpace);
        }
        let index = self.next;
        self.length = length;
        self.next = (index + length) % self.blocks;
        Ok(index)
    }

    fn place(&self, index: u32) -> u64 {
        self.base + u64::from(index % self.blocks)
    }
}

/// What the next checkpoint takes from the last one.
pub(super) struct Checkpoint {
    superblock: Vec<u8>,
    volume: VolumeBlocks,
    objects: Vec<EphemeralObject>,
    queues: [QueueTree; 2],
    descriptors: Ring,
    data: Ring,
    manager: u64,
    /// The entries of the free queue that surely fit.
    pub(super) queue_entries: usize,
    /// Whether the free queue had too many entries for the last checkpoint.
    is_queue_cut: bool,
    /// Whether the first block has an old superblock.
    pub(super) is_open: bool,
}

impl Checkpoint {
    pub(super) fn new(
        bytes: Vec<u8>,
        superblock: &NxSuperblock,
        volume: VolumeBlocks,
        objects: Vec<EphemeralObject>,
        queues: [QueueTree; 2],
    ) -> Result<Self> {
        let ring = |area: &crate::container::CheckpointArea| {
            let is_valid = area.blocks > 0 && area.next < area.blocks && area.len <= area.blocks;
            let base = area.base.as_block().filter(|base| {
                is_valid
                    && base
                        .checked_add(area.blocks.into())
                        .is_some_and(|end| end <= superblock.block_count)
            });
            base.map(|base| Ring {
                base,
                blocks: area.blocks,
                next: area.next,
                length: area.len,
            })
            .ok_or(ApfsError::Malformed {
                structure: "nx_superblock_t",
                reason: "a checkpoint area is outside of the container",
            })
        };
        // A leaf has 100 entries or more, and a root with children has none.
        let queue_entries = 100 * queues[1].limit.saturating_sub(1).max(1);
        Ok(Self {
            superblock: bytes,
            volume,
            objects,
            queues,
            descriptors: ring(&superblock.xp_desc)?,
            data: ring(&superblock.xp_data)?,
            manager: superblock.spaceman_oid.0,
            queue_entries,
            is_queue_cut: false,
            is_open: false,
        })
    }
}

/// A checkpoint that does not change, and is not on the source yet.
pub(super) struct Frozen {
    pub(super) nodes: Numbered<BtreeNode>,
    blocks: Vec<(u64, Vec<u8>)>,
    superblock: (u64, Vec<u8>),
    /// The number of the last change in the checkpoint.
    changes: u64,
}

/// What a commit made, before it becomes the state of the volume.
struct Made {
    blocks: Vec<(u64, Vec<u8>)>,
    superblock: (u64, Vec<u8>),
    descriptors: Ring,
    data: Ring,
    next_oid: u64,
    queue_nodes: [Vec<u64>; 2],
    is_queue_cut: bool,
}

/// Stores the new places of the virtual objects in the map of the volume.
fn store_places<S: ReadAt>(change: &mut Change<'_, S>) -> Result<()> {
    let xid = change.metadata.xid;
    let snapshot = change.metadata.snapshot;
    for index in 0..change.metadata.places.len() {
        let Some(&(oid, place)) = change.metadata.places.iter().nth(index) else {
            break;
        };
        let last = change.floor(Tree::VolumeMap, &pair(oid, u64::MAX))?;
        let old = match last {
            Some((key, _)) if u64_at(&key, 0)? == oid => Some(u64_at(&key, 8)?),
            _ => None,
        };
        let is_in_snapshot = snapshot != 0
            && change
                .floor(Tree::VolumeMap, &pair(oid, snapshot))?
                .is_some_and(|(key, _)| u64_at(&key, 0).is_ok_and(|found| found == oid));
        if let Some(old) = old.filter(|&old| old > snapshot && (place == 0 || old != xid)) {
            change.delete(Tree::VolumeMap, &pair(oid, old))?;
        }
        if place != 0 {
            put_place(change, Tree::VolumeMap, oid, 0, place)?;
        } else if is_in_snapshot {
            put_place(change, Tree::VolumeMap, oid, IS_DELETED, 0)?;
        }
    }
    Ok(())
}

fn put_place<S: ReadAt>(
    change: &mut Change<'_, S>,
    tree: Tree,
    oid: u64,
    flags: u32,
    place: u64,
) -> Result<()> {
    let mut value = [0; 16];
    put(&mut value, 0, flags.to_le_bytes());
    put(&mut value, 4, change.metadata.block_size.to_le_bytes());
    put(&mut value, 8, place.to_le_bytes());
    change.put(tree, &pair(oid, change.metadata.xid), &value)
}

impl Metadata {
    /// Starts a commit. After an error, all changes are still there.
    fn freeze<S: ReadAt>(&mut self, source: &S) -> Result<()> {
        let cell = Shared::try_new(Once::new())?;
        let changes = self.changes;
        self.store_maps(source)?;
        let backup = self.space.save()?;
        let made = match self.make(source) {
            Ok(made) => made,
            Err(error) => {
                self.space.restore(backup);
                self.changes = changes;
                return Err(error);
            }
        };

        // Nothing fails from here on.
        self.numbers.next_oid = made.next_oid;
        let checkpoint = &mut self.checkpoint;
        checkpoint.descriptors = made.descriptors;
        checkpoint.data = made.data;
        checkpoint.is_queue_cut = made.is_queue_cut;
        checkpoint.is_open = true;
        for (queue, nodes) in checkpoint.queues.iter_mut().zip(made.queue_nodes) {
            queue.nodes = nodes;
        }
        checkpoint.superblock.copy_from_slice(&made.superblock.1);
        self.places = Numbered::default();
        self.pending.take();
        self.fresh.take();
        self.changes = changes;
        self.xid += 1;
        cell.call_once(|| Frozen {
            nodes: core::mem::take(&mut self.nodes),
            blocks: made.blocks,
            superblock: made.superblock,
            changes,
        });
        self.frozen = Some(cell);
        Ok(())
    }

    /// Puts the changed objects into the object maps, and moves the superblock of the
    /// volume. A second call after an error does the same again.
    fn store_maps<S: ReadAt>(&mut self, source: &S) -> Result<()> {
        let volume = &self.checkpoint.volume;
        let (oid, old_place) = (volume.oid, volume.place);
        let old_maps = [volume.map_place, volume.container_map_place];
        let xid = self.xid;
        let mut change = Change::new(self, source, 0);
        store_places(&mut change)?;

        let map_place = change.take_block(true)?;
        change.free_block(old_maps[0], true)?;
        let place = change.take_block(false)?;
        change.free_block(old_place, false)?;
        let last = change.floor(Tree::ContainerMap, &pair(oid, u64::MAX))?;
        if let Some((key, _)) = last
            && u64_at(&key, 0)? == oid
            && u64_at(&key, 8)? != xid
        {
            change.delete(Tree::ContainerMap, &key)?;
        }
        put_place(&mut change, Tree::ContainerMap, oid, 0, place)?;
        let container_map_place = change.take_block(false)?;
        change.free_block(old_maps[1], false)?;
        change.finish()?;
        drop(change);

        let volume = &mut self.checkpoint.volume;
        volume.map_place = map_place;
        volume.place = place;
        volume.container_map_place = container_map_place;
        Ok(())
    }

    /// Makes all blocks of the checkpoint that are not nodes of a tree.
    fn make<S: ReadAt>(&mut self, source: &S) -> Result<Made> {
        let mut blocks = Vec::new();
        self.make_volume(&mut blocks)?;
        let xid = self.xid;
        self.space
            .turn_queues(source, xid, self.pending.runs(), &self.held)?;
        let reserved = &self.reserved;
        self.space
            .with_reserved(reserved, |space| space.store(xid, reserved, &mut blocks))?;

        let mut next_oid = self.numbers.next_oid;
        let mut objects = Vec::new();
        for object in &self.checkpoint.objects {
            let block = try_to_vec(&object.block)?;
            try_push(&mut objects, EphemeralObject { block, ..*object })?;
        }
        let mut stored = [0; 2];
        let mut queue_nodes = [Vec::new(), Vec::new()];
        let queues = [&self.space.pool_queue, &self.space.queue];
        for (index, queue) in queues.into_iter().enumerate() {
            let tree = &self.checkpoint.queues[index];
            let result = tree.store(&queue.entries, xid, &mut next_oid, &mut objects)?;
            (stored[index], queue_nodes[index]) = result;
        }
        let count = reserved.runs().iter().map(|run| run.length).sum();
        let block = self.space.manager(count, stored)?;
        let manager = EphemeralObject {
            kind: MANAGER,
            subtype: 0,
            volume: 0,
            oid: self.checkpoint.manager,
            block,
        };
        objects.try_reserve(1)?;
        objects.insert(0, manager);

        let mut data = self.checkpoint.data;
        let mut descriptors = self.checkpoint.descriptors;
        let data_index = data.turn(objects.len())?;
        let descriptor_index = descriptors.turn(2)?;
        let places = (data_index..).map(|index| data.place(index));
        let mut map = self.place_objects(objects, places, &mut blocks)?;
        let map_place = descriptors.place(descriptor_index);
        put_header(&mut map, map_place, xid, CHECKPOINT_MAP, 0);
        seal(&mut map);
        try_push(&mut blocks, (map_place, map))?;

        let mut superblock = try_to_vec(&self.checkpoint.superblock)?;
        put(&mut superblock, place::NEXT_OID, next_oid.to_le_bytes());
        put(&mut superblock, place::NEXT_XID, (xid + 1).to_le_bytes());
        let words = [
            descriptors.next,
            data.next,
            descriptor_index,
            descriptors.length,
            data_index,
            data.length,
        ];
        for (word, offset) in words.into_iter().zip((place::AREAS..).step_by(4)) {
            put(&mut superblock, offset, word.to_le_bytes());
        }
        let map = self.checkpoint.volume.container_map_place;
        put(&mut superblock, place::CONTAINER_MAP, map.to_le_bytes());
        put_header(&mut superblock, 1, xid, SUPERBLOCK, 0);
        seal(&mut superblock);
        Ok(Made {
            blocks,
            superblock: (descriptors.place(descriptor_index + 1), superblock),
            descriptors,
            data,
            next_oid,
            queue_nodes,
            is_queue_cut: stored[1] < self.space.queue.entries.len(),
        })
    }

    /// Gives each object its place, and returns the map with all of them.
    fn place_objects(
        &self,
        objects: Vec<EphemeralObject>,
        places: impl Iterator<Item = u64>,
        blocks: &mut Vec<(u64, Vec<u8>)>,
    ) -> Result<Vec<u8>> {
        let mut map = try_zeroed(self.block_size as usize)?;
        if 40 + objects.len() * MAPPING > map.len() {
            return Err(ApfsError::Unsupported("a checkpoint with many objects"));
        }
        let count = u32::try_from(objects.len()).unwrap_or(u32::MAX);
        put(&mut map, 32, IS_LAST.to_le_bytes());
        put(&mut map, 36, count.to_le_bytes());
        for ((mut object, place), offset) in
            objects.into_iter().zip(places).zip((40..).step_by(MAPPING))
        {
            for (word, step) in [object.kind, object.subtype, self.block_size]
                .into_iter()
                .zip([0, 4, 8])
            {
                put(&mut map, offset + step, word.to_le_bytes());
            }
            for (number, step) in [object.volume, object.oid, place]
                .into_iter()
                .zip([16, 24, 32])
            {
                put(&mut map, offset + step, number.to_le_bytes());
            }
            put_header(
                &mut object.block,
                object.oid,
                self.xid,
                object.kind,
                object.subtype,
            );
            seal(&mut object.block);
            try_push(blocks, (place, object.block))?;
        }
        Ok(map)
    }

    /// Makes the superblock of the volume and the heads of the object maps.
    fn make_volume(&self, blocks: &mut Vec<(u64, Vec<u8>)>) -> Result<()> {
        let numbers: &Numbers = &self.numbers;
        let volume = &self.checkpoint.volume;
        let mut block = try_to_vec(&volume.superblock)?;
        let fields = [
            (place::BLOCKS, numbers.blocks),
            (place::VOLUME_MAP, volume.map_place),
            (place::EXTENTS, numbers.extents),
            (place::NEXT_OBJECT, numbers.next_object),
            (place::FILES, numbers.files),
            (place::FILES + 8, numbers.directories),
            (place::FILES + 16, numbers.links),
            (place::FILES + 24, numbers.others),
            (place::TAKEN, numbers.taken),
            (place::TAKEN + 8, numbers.freed),
            (place::TIME, numbers.time),
        ];
        for (offset, value) in fields {
            put(&mut block, offset, value.to_le_bytes());
        }
        // The list has the last program first.
        let list = &mut block[place::PROGRAMS..][..PROGRAMS * PROGRAM_RECORD];
        if !list.starts_with(PROGRAM) {
            list.copy_within(..(PROGRAMS - 1) * PROGRAM_RECORD, PROGRAM_RECORD);
            list[..PROGRAM_RECORD].fill(0);
            list[..PROGRAM.len()].copy_from_slice(PROGRAM);
        }
        put(list, 32, numbers.time.to_le_bytes());
        put(list, 40, self.xid.to_le_bytes());
        put_header(&mut block, volume.oid, self.xid, VOLUME, 0);
        seal(&mut block);
        try_push(blocks, (volume.place, block))?;

        for (place, map, tree) in [
            (volume.map_place, &volume.map, numbers.volume_map),
            (
                volume.container_map_place,
                &volume.container_map,
                numbers.container_map,
            ),
        ] {
            let mut block = try_to_vec(map)?;
            put(&mut block, place::MAP_TREE, tree.to_le_bytes());
            put_header(&mut block, place, self.xid, MAP, 0);
            seal(&mut block);
            try_push(blocks, (place, block))?;
        }
        Ok(())
    }

    /// The commit is complete.
    fn thaw(&mut self) {
        self.frozen = None;
        // The cache can have the old content of the blocks that the commit wrote.
        self.cache = crate::btree::BtreeNodeCache::new();
    }
}

impl QueueTree {
    /// Makes the nodes for the entries. Returns how many entries fit, and the names of the
    /// nodes below the root.
    fn store(
        &self,
        entries: &[Freed],
        xid: u64,
        next_oid: &mut u64,
        objects: &mut Vec<EphemeralObject>,
    ) -> Result<(usize, Vec<u64>)> {
        let mut pairs = Vec::new();
        pairs.try_reserve_exact(entries.len())?;
        pairs.extend(entries.iter().map(|entry| {
            let length = entry.run.length.to_le_bytes();
            (pair(entry.xid, entry.run.start), length)
        }));
        let mut list: Vec<Entry<'_>> = Vec::new();
        list.try_reserve_exact(pairs.len())?;
        // A key without a value is one block.
        list.extend(pairs.iter().map(|(key, length)| {
            let value = (length[..] != 1_u64.to_le_bytes()).then_some(&length[..]);
            (&key[..], value)
        }));

        let object = |oid, kind, block| EphemeralObject {
            kind,
            subtype: QUEUE_SUBTYPE,
            volume: 0,
            oid,
            block,
        };
        let mut info = self.info;
        let mut oids = Vec::new();
        let mut links: Vec<([u8; 16], [u8; 8])> = Vec::new();
        let mut stored = list.len();
        if !self.shape.fits(&list, 0, true) {
            let mut start = 0;
            while start < list.len() && oids.len() + 1 < self.limit.max(2) {
                let count = self.shape.split(&list[start..], 0, true)?;
                let oid = self.nodes.get(oids.len()).copied().unwrap_or_else(|| {
                    *next_oid += 1;
                    *next_oid - 1
                });
                let part = &list[start..start + count];
                let block = self.shape.encode((oid, xid), 0, part, None)?;
                try_push(objects, object(oid, NODE, block))?;
                try_push(&mut oids, oid)?;
                try_push(&mut links, (pairs[start].0, oid.to_le_bytes()))?;
                start += count;
            }
            stored = start;
        }
        let mut root: Vec<Entry<'_>> = Vec::new();
        root.try_reserve_exact(links.len())?;
        root.extend(links.iter().map(|(key, link)| (&key[..], Some(&link[..]))));
        info.key_count = stored as u64;
        info.node_count = 1 + oids.len() as u64;
        let (level, top) = if oids.is_empty() {
            (0, &list)
        } else {
            (1, &root)
        };
        let block = self
            .shape
            .encode((self.root, xid), level, top, Some(&info))?;
        try_push(objects, object(self.root, ROOT, block))?;
        Ok((stored, oids))
    }
}

impl<S: WriteAt> ApfsWriter<S> {
    /// Makes all changes until now durable, as one checkpoint.
    ///
    /// Several calls at the same time share a checkpoint: a call that waited for another
    /// one returns at once if that one had its changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the source fails. The changes stay in memory, and the next
    /// call tries again. The source then has the last checkpoint, or the new one.
    pub fn flush(&self) -> Result<()> {
        self.commit(false)
    }

    /// Makes a checkpoint. With `always`, it makes one also without a change.
    pub(super) fn commit(&self, always: bool) -> Result<()> {
        let wanted = self.metadata.share().changes;
        let mut done = self.journal.lock();
        // A commit that failed comes first.
        self.write_checkpoint(&mut done)?;
        if always || *done < wanted {
            self.metadata.lock().freeze(&self.source)?;
            self.write_checkpoint(&mut done)?;
        }
        Ok(())
    }

    /// Ends the changes with a last checkpoint, and marks the container as closed.
    ///
    /// # Errors
    ///
    /// See [`flush`](Self::flush).
    pub fn finish(&mut self) -> Result<()> {
        self.metadata.get_mut().free_removed();
        self.flush()?;
        // A checkpoint can have blocks that are in use without an owner, if the free queue
        // was too short. The next ones have more room.
        while self.metadata.share().checkpoint.is_queue_cut {
            self.commit(true)?;
        }
        let metadata = self.metadata.get_mut();
        if metadata.checkpoint.is_open {
            self.source
                .write_all_at(0, &metadata.checkpoint.superblock)?;
            self.source.flush()?;
            metadata.checkpoint.is_open = false;
        }
        Ok(())
    }

    /// Writes the frozen checkpoint, if there is one.
    fn write_checkpoint(&self, done: &mut u64) -> Result<()> {
        let frozen = self.metadata.share().frozen.clone();
        let Some(frozen) = frozen.as_ref().and_then(|frozen| frozen.get()) else {
            return Ok(());
        };
        let nodes = frozen
            .nodes
            .iter()
            .map(|(place, node)| (*place, node.bytes()));
        let blocks = frozen.blocks.iter();
        let blocks = blocks.map(|(place, block)| (*place, block.as_slice()));
        for (place, block) in nodes.chain(blocks) {
            self.write_block(place, block)?;
        }
        self.source.flush()?;
        self.write_block(frozen.superblock.0, &frozen.superblock.1)?;
        self.source.flush()?;
        self.metadata.lock().thaw();
        *done = frozen.changes;
        Ok(())
    }

    fn write_block(&self, place: u64, block: &[u8]) -> Result<()> {
        let offset = place * u64::from(self.block_size);
        Ok(self.source.write_all_at(offset, block)?)
    }
}
