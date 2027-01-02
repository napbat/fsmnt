//! Makes small volumes, as `mkfs.btrfs` does.

use std::collections::BTreeMap;

use fsmnt_testkit::SharedImage;
use zerocopy::{FromBytes, IntoBytes, U16, U32, U64};

use crate::checksum::ChecksumType;
use crate::chunk::{ChunkMapping, ChunkStripe, content, profile};
use crate::io::WriteAt;
use crate::item::name_hash;
use crate::item::raw::{RawInodeItem, RawRootItem};
use crate::superblock::RawSuperblock;
use crate::write::device::{Device, Geometry, Volume};
use crate::write::layout::{self, Header};
use crate::write::superblock::places;
use crate::{DiskKey, SUPERBLOCK_MAGIC, SUPERBLOCK_SIZE};

const MIB: u64 = 1 << 20;
const FSID: [u8; 16] = [0x5a; 16];
const CHUNK_TREE_UUID: [u8; 16] = [0x33; 16];
const SECTOR: usize = 4096;
const SECTOR_BYTES: u32 = 4096;
/// The tree for moved data, which a mount needs.
const DATA_RELOCATION: u64 = u64::MAX - 8;

/// What a volume looks like.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a feature of the format"
)]
#[derive(Clone, Copy, Debug)]
pub(super) struct Layout {
    pub(super) node_size: usize,
    pub(super) checksum: ChecksumType,
    pub(super) devices: usize,
    /// The size of each device in MiB.
    pub(super) size: u64,
    pub(super) data: u64,
    pub(super) metadata: u64,
    pub(super) no_holes: bool,
    pub(super) skinny: bool,
    pub(super) free_space_tree: bool,
    pub(super) group_tree: bool,
    pub(super) mixed: bool,
}

pub(super) const SINGLE: Layout = Layout {
    node_size: 16 << 10,
    checksum: ChecksumType::Crc32c,
    devices: 1,
    size: 48,
    data: 0,
    metadata: 0,
    no_holes: true,
    skinny: true,
    free_space_tree: true,
    group_tree: false,
    mixed: false,
};

/// One volume for each profile, and each size of a node.
pub(super) const LAYOUTS: [Layout; 9] = [
    SINGLE,
    Layout {
        node_size: 4 << 10,
        metadata: profile::DUP,
        group_tree: true,
        ..SINGLE
    },
    Layout {
        node_size: 64 << 10,
        metadata: profile::DUP,
        size: 96,
        no_holes: false,
        ..SINGLE
    },
    Layout {
        node_size: 4 << 10,
        mixed: true,
        skinny: false,
        free_space_tree: false,
        no_holes: false,
        ..SINGLE
    },
    Layout {
        devices: 2,
        data: profile::RAID1,
        metadata: profile::RAID1,
        checksum: ChecksumType::XxHash64,
        ..SINGLE
    },
    Layout {
        node_size: 8 << 10,
        devices: 3,
        data: profile::RAID0,
        metadata: profile::RAID1C3,
        checksum: ChecksumType::Sha256,
        ..SINGLE
    },
    Layout {
        devices: 4,
        data: profile::RAID10,
        metadata: profile::RAID1C4,
        checksum: ChecksumType::Blake2b256,
        ..SINGLE
    },
    Layout {
        node_size: 32 << 10,
        devices: 4,
        data: profile::RAID1C3,
        metadata: profile::RAID10,
        ..SINGLE
    },
    Layout {
        node_size: 4 << 10,
        devices: 2,
        data: 0,
        metadata: profile::RAID0,
        skinny: false,
        ..SINGLE
    },
];

type Items = BTreeMap<(u64, u8, u64), Vec<u8>>;

fn numbers(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn device_uuid(index: usize) -> [u8; 16] {
    [u8::try_from(index + 1).unwrap(); 16]
}

/// The bytes of a device that chunks have.
fn device_length(chunks: &[ChunkMapping], index: usize) -> u64 {
    let uses = |stripe: &&ChunkStripe| stripe.device_id == index as u64 + 1;
    chunks
        .iter()
        .map(|chunk| stripe_length(chunk) * chunk.stripes.iter().filter(uses).count() as u64)
        .sum()
}

/// The number of copies and of stripes of a chunk.
fn stripes(flags: u64, devices: usize) -> Vec<usize> {
    match flags & profile::MASK {
        0 => vec![0],
        profile::DUP => vec![0, 0],
        profile::RAID1 => vec![0, 1],
        profile::RAID1C3 => vec![0, 1, 2],
        _ => (0..devices).collect(),
    }
}

impl Layout {
    fn chunks(&self) -> Vec<ChunkMapping> {
        let groups = if self.mixed {
            vec![
                (content::SYSTEM | self.metadata, 1),
                (content::DATA | content::METADATA | self.data, 8),
            ]
        } else {
            vec![
                (content::SYSTEM | self.metadata, 1),
                (content::METADATA | self.metadata, 4),
                (content::DATA | self.data, 4),
            ]
        };
        let mut next = vec![MIB; self.devices];
        let mut logical = 16 * MIB;
        let mut chunks = Vec::new();
        for (flags, size) in groups {
            let length = size * MIB * (self.node_size as u64 >> 14).max(1);
            let devices = stripes(flags, self.devices);
            let copies = match flags & profile::MASK {
                0 | profile::RAID0 => 1,
                profile::RAID10 => 2,
                _ => devices.len(),
            };
            let chunk = ChunkMapping {
                logical,
                length: length * (devices.len() / copies) as u64,
                stripe_length: 64 << 10,
                flags,
                sub_stripes: if flags & profile::RAID10 != 0 { 2 } else { 1 },
                stripes: devices
                    .into_iter()
                    .map(|device| {
                        next[device] += length;
                        ChunkStripe {
                            device_id: device as u64 + 1,
                            offset: next[device] - length,
                            device_uuid: device_uuid(device),
                        }
                    })
                    .collect(),
            };
            logical += chunk.length + MIB;
            chunks.push(chunk);
        }
        chunks
    }

    pub(super) fn geometry(&self) -> Geometry {
        Geometry {
            node_size: self.node_size,
            sector_size: SECTOR,
            checksum: self.checksum,
            fsid: FSID,
            chunk_tree_uuid: CHUNK_TREE_UUID,
            no_holes: self.no_holes,
            skinny_metadata: self.skinny,
            mixed_groups: self.mixed,
            extended_references: true,
        }
    }

    fn device_item(&self, chunks: &[ChunkMapping], index: usize) -> Vec<u8> {
        let mut item = vec![0; 98];
        item[..24].copy_from_slice(&numbers(&[
            index as u64 + 1,
            self.size * MIB,
            device_length(chunks, index),
        ]));
        for at in [24, 28, 32] {
            item[at..at + 4].copy_from_slice(&SECTOR_BYTES.to_le_bytes());
        }
        item[66..82].copy_from_slice(&device_uuid(index));
        item[82..].copy_from_slice(&FSID);
        item
    }

    /// Makes the devices of an empty volume.
    pub(super) fn format(&self) -> Vec<SharedImage> {
        let chunks = self.chunks();
        let images: Vec<SharedImage> = (0..self.devices)
            .map(|_| SharedImage::new(vec![0; usize::try_from(self.size * MIB).unwrap()]))
            .collect();
        let devices = images.iter().enumerate().map(|(index, image)| Device {
            reader: image.clone(),
            id: index as u64 + 1,
            uuid: device_uuid(index),
        });
        let volume = Volume::new(devices.collect(), &chunks, self.geometry()).unwrap();

        let mut ids = vec![1, 2, 3, 4, 5, 7, DATA_RELOCATION];
        if self.free_space_tree {
            ids.push(10);
        }
        if self.group_tree {
            ids.push(11);
        }
        let node = self.node_size as u64;
        let mut next = chunks[1].logical;
        let places: BTreeMap<u64, u64> = ids
            .iter()
            .map(|&id| {
                if id == 3 {
                    return (id, chunks[0].logical);
                }
                next += node;
                (id, next - node)
            })
            .collect();
        let trees = self.trees(&chunks, &places);
        for (id, items) in &trees {
            self.write_leaf(&volume, *id, places[id], items);
        }
        self.write_superblocks(&images, &chunks, &places);
        images
    }

    fn trees(&self, chunks: &[ChunkMapping], places: &BTreeMap<u64, u64>) -> BTreeMap<u64, Items> {
        let node = self.node_size as u64;
        let mut trees: BTreeMap<u64, Items> = places.keys().map(|&id| (id, Items::new())).collect();
        let mut add = |tree: u64, key: (u64, u8, u64), item: Vec<u8>| {
            assert!(trees.get_mut(&tree).unwrap().insert(key, item).is_none());
        };
        for (&id, &place) in places {
            if self.skinny {
                let mut item = numbers(&[1, 1, 2]);
                item.push(176);
                item.extend(numbers(&[id]));
                add(2, (place, 169, 0), item);
            } else {
                let mut item = numbers(&[1, 1, 2]);
                item.extend([0; 18]);
                item.push(176);
                item.extend(numbers(&[id]));
                add(2, (place, 168, node), item);
            }
            if !matches!(id, 1 | 3) {
                add(1, (id, 132, 0), self.root_item(place));
            }
        }
        for chunk in chunks {
            let used = places
                .values()
                .filter(|place| chunk.contains(**place))
                .count() as u64
                * node;
            let tree = if self.group_tree { 11 } else { 2 };
            add(
                tree,
                (chunk.logical, 192, chunk.length),
                numbers(&[used, 256, chunk.flags]),
            );
            if self.free_space_tree {
                let mut info = 1_u32.to_le_bytes().to_vec();
                info.extend([0; 4]);
                add(10, (chunk.logical, 198, chunk.length), info);
                // All blocks are at the start of their chunk.
                add(
                    10,
                    (chunk.logical + used, 199, chunk.length - used),
                    Vec::new(),
                );
            }
            add(3, (256, 228, chunk.logical), chunk_item(chunk));
            for stripe in &chunk.stripes {
                let mut item = numbers(&[3, 256, chunk.logical, stripe_length(chunk)]);
                item.extend(CHUNK_TREE_UUID);
                add(4, (stripe.device_id, 204, stripe.offset), item);
            }
        }
        for index in 0..self.devices {
            let item = self.device_item(chunks, index);
            add(3, (1, 216, index as u64 + 1), item);
        }
        for (tree, inode) in [(5, 256), (DATA_RELOCATION, 256), (1, 6)] {
            let mut raw = RawInodeItem::read_from_bytes(&[0; 160]).unwrap();
            raw.generation = U64::new(1);
            raw.link_count = U32::new(1);
            raw.mode = U32::new(0o040_755);
            raw.allocated_bytes = U64::new(node);
            add(tree, (inode, 1, 0), raw.as_bytes().to_vec());
            let mut name = numbers(&[0]);
            name.extend([2, 0, b'.', b'.']);
            add(tree, (inode, 12, inode), name);
        }
        let mut entry = layout::key_bytes(DiskKey::range_end(5, 132)).to_vec();
        entry.extend(numbers(&[1]));
        entry.extend([0, 0, 7, 0, 2]);
        entry.extend(b"default");
        add(1, (6, 84, name_hash(b"default")), entry);
        trees
    }

    fn root_item(&self, place: u64) -> Vec<u8> {
        let mut raw = RawRootItem::read_from_bytes(&[0; 439]).unwrap();
        raw.legacy.inode.generation = U64::new(1);
        raw.legacy.inode.size = U64::new(3);
        raw.legacy.inode.link_count = U32::new(1);
        raw.legacy.inode.allocated_bytes = U64::new(self.node_size as u64);
        raw.legacy.inode.mode = U32::new(0o040_755);
        raw.legacy.generation = U64::new(1);
        raw.legacy.root_directory_id = U64::new(256);
        raw.legacy.logical = U64::new(place);
        raw.legacy.bytes_used = U64::new(self.node_size as u64);
        raw.legacy.references = U32::new(1);
        raw.extension.generation = U64::new(1);
        raw.as_bytes().to_vec()
    }

    fn write_leaf(&self, volume: &Volume<SharedImage>, id: u64, place: u64, items: &Items) {
        let mut block = vec![0; self.node_size];
        layout::format(&mut block, &FSID, &CHUNK_TREE_UUID, 0);
        layout::set_header(
            &mut block,
            Header {
                logical: place,
                generation: 1,
                owner: id,
            },
        );
        for (slot, (&(object_id, item_type, offset), item)) in items.iter().enumerate() {
            let key = DiskKey {
                object_id,
                item_type,
                offset,
            };
            layout::insert_item(&mut block, slot, key, item.len());
            layout::item_mut(&mut block, slot).copy_from_slice(item);
        }
        let sum = self.checksum.compute(&block[32..]);
        block[..32].copy_from_slice(&sum);
        volume.write(place, &block).unwrap();
    }

    fn write_superblocks(
        &self,
        images: &[SharedImage],
        chunks: &[ChunkMapping],
        places_of_trees: &BTreeMap<u64, u64>,
    ) {
        let node = u32::try_from(self.node_size).unwrap();
        let mut bytes = vec![0; SUPERBLOCK_SIZE];
        let raw = RawSuperblock::mut_from_bytes(&mut bytes).unwrap();
        raw.fsid = FSID;
        raw.flags = U64::new(1);
        raw.magic = SUPERBLOCK_MAGIC;
        raw.generation = U64::new(1);
        raw.root = U64::new(places_of_trees[&1]);
        raw.chunk_root = U64::new(places_of_trees[&3]);
        raw.total_bytes = U64::new(self.size * MIB * self.devices as u64);
        raw.bytes_used = U64::new(places_of_trees.len() as u64 * self.node_size as u64);
        raw.root_dir_object_id = U64::new(6);
        raw.num_devices = U64::new(self.devices as u64);
        raw.sector_size = U32::new(SECTOR_BYTES);
        raw.node_size = U32::new(node);
        raw.leaf_size = U32::new(node);
        raw.stripe_size = U32::new(SECTOR_BYTES);
        raw.chunk_root_generation = U64::new(1);
        raw.checksum_type = U16::new(match self.checksum {
            ChecksumType::Crc32c => 0,
            ChecksumType::XxHash64 => 1,
            ChecksumType::Sha256 => 2,
            ChecksumType::Blake2b256 => 3,
        });
        let mut incompat = 1 | 1 << 6;
        for (is_set, flag) in [
            (self.mixed, 1 << 2),
            (self.node_size > SECTOR, 1 << 5),
            (self.skinny, 1 << 8),
            (self.no_holes, 1 << 9),
            (
                (self.data | self.metadata) & (profile::RAID1C3 | profile::RAID1C4) != 0,
                1 << 11,
            ),
        ] {
            if is_set {
                incompat |= flag;
            }
        }
        raw.incompat_flags = U64::new(incompat);
        let space = if self.free_space_tree { 3 } else { 0 };
        let groups = if self.group_tree { 8 } else { 0 };
        raw.compat_ro_flags = U64::new(space | groups);
        let mut array = layout::key_bytes(DiskKey {
            object_id: 256,
            item_type: 228,
            offset: chunks[0].logical,
        })
        .to_vec();
        array.extend(chunk_item(&chunks[0]));
        raw.system_chunk_array[..array.len()].copy_from_slice(&array);
        raw.system_chunk_array_size = U32::new(u32::try_from(array.len()).unwrap());
        for (index, image) in images.iter().enumerate() {
            let item = self.device_item(chunks, index);
            for place in places(self.size * MIB) {
                let raw = RawSuperblock::mut_from_bytes(&mut bytes).unwrap();
                raw.device.as_mut_bytes().copy_from_slice(&item);
                raw.physical_address = U64::new(place);
                let sum = self.checksum.compute(&bytes[32..]);
                bytes[..32].copy_from_slice(&sum);
                image.write_all_at(place, &bytes).unwrap();
            }
        }
    }
}

fn stripe_length(chunk: &ChunkMapping) -> u64 {
    let copies = match chunk.flags & profile::MASK {
        0 | profile::RAID0 => 1,
        profile::RAID10 => 2,
        _ => chunk.stripes.len(),
    };
    chunk.length / (chunk.stripes.len() / copies) as u64
}

fn chunk_item(chunk: &ChunkMapping) -> Vec<u8> {
    let mut item = numbers(&[chunk.length, 2, 64 << 10, chunk.flags]);
    for value in [64_u32 << 10, 64 << 10, SECTOR_BYTES] {
        item.extend(value.to_le_bytes());
    }
    item.extend(u16::try_from(chunk.stripes.len()).unwrap().to_le_bytes());
    item.extend(chunk.sub_stripes.to_le_bytes());
    for stripe in &chunk.stripes {
        item.extend(numbers(&[stripe.device_id, stripe.offset]));
        item.extend(stripe.device_uuid);
    }
    item
}
