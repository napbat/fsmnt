//! A checker for a container: what is in it, and who uses each block.
//!
//! It reads the structures by itself, and shares no code with the writer.

use std::collections::{BTreeMap, BTreeSet};

use fs_apfs::checksum::verify_block;
use fs_apfs::io::Cursor;
use fs_apfs::{Apfs, DirEntryType, File, NxSuperblock, Oid, Volume, Xattr, latest_checkpoint};

/// What a path has.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Object {
    File(Vec<u8>),
    Directory,
    Link(String),
    Other,
}

/// The objects by their paths, with their extended attributes.
pub(crate) type Contents = BTreeMap<String, (Object, BTreeMap<String, Vec<u8>>)>;

/// Reads all files of the first volume.
pub(crate) fn contents(image: &[u8]) -> Contents {
    let mut reader = Cursor::new(image);
    let apfs = Apfs::new(&mut reader).expect("a container");
    let volume = Volume::open(&apfs, &mut reader, 0).expect("a volume");
    contents_of(&mut reader, &apfs, &volume)
}

/// Reads all files of each snapshot.
pub(crate) fn snapshots(image: &[u8]) -> Vec<Contents> {
    let mut reader = Cursor::new(image);
    let apfs = Apfs::new(&mut reader).expect("a container");
    let volume = Volume::open(&apfs, &mut reader, 0).expect("a volume");
    let snapshots = volume.snapshots(&mut reader).expect("the snapshots");
    let names = snapshots.into_iter().map(|snapshot| snapshot.name);
    names
        .map(|name| {
            let volume = volume.open_snapshot_by_name(&mut reader, &name);
            contents_of(&mut reader, &apfs, &volume.expect("open the snapshot"))
        })
        .collect()
}

fn contents_of(reader: &mut Cursor<&[u8]>, apfs: &Apfs, volume: &Volume) -> Contents {
    let mut found = Contents::new();
    let mut open = vec![(2, String::new())];
    while let Some((directory, path)) = open.pop() {
        let inode = volume.inode(reader, directory).expect("an inode");
        let count = inode.expect("the directory").child_count();
        let entries = volume.read_dir(reader, directory).expect("a list");
        assert_eq!(usize::try_from(count), Ok(entries.len()), "{path}");
        for entry in entries {
            let path = format!("{path}/{}", entry.name);
            let id = entry.file_id;
            let inode = volume.inode(reader, id).expect("an inode");
            let inode = inode.expect("the inode of an entry");
            let object = match entry.file_type {
                DirEntryType::Directory => {
                    open.push((id, path.clone()));
                    Object::Directory
                }
                DirEntryType::Symlink => {
                    Object::Link(volume.read_symlink(reader, id).expect("a link"))
                }
                DirEntryType::Regular => {
                    let fields = fs_apfs::ExtendedFields::parse(&inode.xfields).expect("fields");
                    let size = fields.dstream().map_or(0, |stream| u64_at(stream, 0));
                    let file = File::open(volume.catalog(), reader, inode.private_id, size)
                        .expect("a file");
                    Object::File(file.read_all(reader, apfs.block_size()).expect("read"))
                }
                _ => Object::Other,
            };
            let attributes = Xattr::list(volume.catalog(), reader, id).expect("attributes");
            let attributes = attributes.into_iter().filter(|attribute| {
                // The target is in the object already.
                attribute.name != "com.apple.fs.symlink"
            });
            let attributes = attributes.map(|attribute| {
                let value = attribute
                    .read(volume.catalog(), reader, apfs.block_size())
                    .expect("a value");
                (attribute.name, value)
            });
            let attributes = attributes.collect();
            assert!(found.insert(path, (object, attributes)).is_none());
        }
    }
    found
}

fn u16_at(bytes: &[u8], offset: usize) -> usize {
    usize::from(u16::from_le_bytes(
        bytes[offset..offset + 2].try_into().expect("2 bytes"),
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8 bytes"))
}

const BLOCK: usize = 4096;

/// Counts the users of each block.
struct Blocks<'i> {
    image: &'i [u8],
    used: BTreeMap<u64, &'static str>,
}

impl<'i> Blocks<'i> {
    fn get(&self, place: u64) -> &'i [u8] {
        let start = usize::try_from(place).expect("a small image") * BLOCK;
        &self.image[start..start + BLOCK]
    }

    fn take(&mut self, start: u64, length: u64, user: &'static str) {
        for block in start..start + length {
            let before = self.used.insert(block, user);
            assert_eq!(before, None, "block {block} is {user} too");
        }
    }

    /// A block that has a checksum and one user.
    fn object(&mut self, place: u64, user: &'static str) -> &'i [u8] {
        self.take(place, 1, user);
        let block = self.get(place);
        assert!(verify_block(block), "the checksum of {user} {place}");
        block
    }

    /// Returns the records of a tree, and the number of its nodes.
    fn tree(
        &mut self,
        root: u64,
        user: Option<&'static str>,
        sizes: (usize, usize),
        place_of: &dyn Fn(u64) -> u64,
    ) -> Vec<(&'i [u8], Option<&'i [u8]>)> {
        let mut records = Vec::new();
        let mut nodes = 0;
        let mut open = vec![place_of(root)];
        let info = &self.get(place_of(root))[BLOCK - 40..];
        while let Some(place) = open.pop() {
            nodes += 1;
            let node = match user {
                Some(user) => self.object(place, user),
                None => self.get(place),
            };
            let is_root = nodes == 1;
            let is_fixed = node[32] & 4 != 0;
            let level = u16_at(node, 34);
            let keys = 56 + u16_at(node, 40) + u16_at(node, 42);
            let end = BLOCK - if is_root { 40 } else { 0 };
            let mut children = Vec::new();
            for index in 0..u32_at(node, 36) as usize {
                let (key, value) = if is_fixed {
                    let entry = 56 + index * 4;
                    let length = if level > 0 { 8 } else { sizes.1 };
                    (
                        (u16_at(node, entry), sizes.0),
                        (u16_at(node, entry + 2), length),
                    )
                } else {
                    let entry = 56 + index * 8;
                    (
                        (u16_at(node, entry), u16_at(node, entry + 2)),
                        (u16_at(node, entry + 4), u16_at(node, entry + 6)),
                    )
                };
                let key = &node[keys + key.0..][..key.1];
                let value = (value.0 != 0xFFFF).then(|| &node[end - value.0..][..value.1]);
                if level > 0 {
                    children.push(place_of(u64_at(value.expect("a child"), 0)));
                } else {
                    records.push((key, value));
                }
            }
            open.extend(children.into_iter().rev());
        }
        assert_eq!(u64_at(info, 24), records.len() as u64, "keys of {user:?}");
        assert_eq!(u64_at(info, 32), nodes, "nodes of {user:?}");
        records
    }
}

/// Checks a container, and returns what is in it. With snapshots, it only reads the files.
pub(crate) fn check(image: &[u8]) -> Contents {
    if !snapshots(image).is_empty() {
        return contents(image);
    }
    let mut reader = Cursor::new(image);
    let first = NxSuperblock::parse(image).expect("a container");
    let last = latest_checkpoint(&mut reader, &first).expect("a checkpoint");
    let superblock = &last.superblock;
    let mut blocks = Blocks {
        image,
        used: BTreeMap::new(),
    };
    blocks.take(0, 1, "the first superblock");
    for area in [&superblock.xp_desc, &superblock.xp_data] {
        let base = area.base.as_block().expect("an area");
        blocks.take(base, u64::from(area.blocks), "a checkpoint area");
    }
    let ephemeral = |oid: u64| {
        let place = last.resolve_ephemeral(Oid(oid));
        place.and_then(fs_apfs::Paddr::as_block).expect("an object")
    };
    check_volume(&mut blocks, superblock.omap_oid.0);
    check_space(
        &mut blocks,
        ephemeral(superblock.spaceman_oid.0),
        &ephemeral,
    );
    contents(image)
}

fn check_volume(blocks: &mut Blocks<'_>, container_map: u64) {
    let map = |blocks: &mut Blocks<'_>, place| -> BTreeMap<u64, u64> {
        let map = blocks.object(place, "an object map");
        let records = blocks.tree(u64_at(map, 48), Some("a map node"), (16, 16), &|oid| oid);
        let count = records.len();
        let places: BTreeMap<u64, u64> = records
            .into_iter()
            .map(|(key, value)| (u64_at(key, 0), u64_at(value.expect("a place"), 8)))
            .collect();
        assert_eq!(places.len(), count, "old versions in a map");
        places
    };
    let volumes = map(blocks, container_map);
    for &place in volumes.values() {
        let volume = blocks.object(place, "a volume");
        let before = blocks.used.len() as u64;
        let places = map(blocks, u64_at(volume, 128));
        let catalog = blocks.tree(u64_at(volume, 136), Some("the catalog"), (0, 0), &|oid| {
            places[&oid]
        });
        let nodes = blocks.used.values().filter(|user| **user == "the catalog");
        assert_eq!(nodes.count(), places.len(), "objects without a user");
        let extents = blocks.tree(
            u64_at(volume, 144),
            Some("an extent node"),
            (0, 0),
            &|oid| oid,
        );
        blocks.tree(
            u64_at(volume, 152),
            Some("a snapshot node"),
            (0, 0),
            &|oid| oid,
        );

        let mut counts: BTreeMap<u64, i32> = BTreeMap::new();
        for (key, value) in &catalog {
            let value = value.expect("a value");
            if key[7] >> 4 == 8 && u64_at(value, 8) != 0 {
                let length = (u64_at(value, 0) & ((1 << 56) - 1)) / BLOCK as u64;
                for block in 0..length {
                    *counts.entry(u64_at(value, 8) + block).or_default() += 1;
                }
            }
        }
        let mut owned = BTreeMap::new();
        for (key, value) in extents {
            let value = value.expect("a value");
            let start = u64_at(key, 0) & ((1 << 60) - 1);
            let length = u64_at(value, 0) & ((1 << 60) - 1);
            blocks.take(start, length, "data");
            let count = u32_at(value, 16).cast_signed();
            owned.extend((start..start + length).map(|block| (block, count)));
        }
        assert!(owned == counts, "the users of the data");
        assert_eq!(u64_at(volume, 88), blocks.used.len() as u64 - before);

        let keys: BTreeSet<&[u8]> = catalog.iter().map(|(key, _)| *key).collect();
        assert_eq!(keys.len(), catalog.len(), "a key is there two times");
    }
}

fn check_space(blocks: &mut Blocks<'_>, manager: u64, ephemeral: &dyn Fn(u64) -> u64) {
    let manager = blocks.get(manager);
    assert!(verify_block(manager));
    let queue = |blocks: &mut Blocks<'_>, index: usize| -> Vec<(u64, u64)> {
        let queue = 200 + 40 * index;
        let records = blocks.tree(u64_at(manager, queue + 8), None, (16, 8), ephemeral);
        let runs: Vec<_> = records
            .into_iter()
            .map(|(key, value)| (u64_at(key, 8), value.map_or(1, |value| u64_at(value, 0))))
            .collect();
        let count: u64 = runs.iter().map(|run| run.1).sum();
        assert_eq!(u64_at(manager, queue), count, "the count of a queue");
        runs
    };
    let pool_queue = queue(blocks, 0);
    for (start, length) in queue(blocks, 1) {
        blocks.take(start, length, "in the queue");
    }
    let (pool, pool_blocks) = (u64_at(manager, 176), u64_at(manager, 152));
    let ring = u64_at(manager, 168);
    blocks.take(ring, u64::from(u32_at(manager, 164)), "the ring");
    blocks.take(pool, pool_blocks, "the pool");

    let mut pool_used = BTreeSet::new();
    for (start, length) in pool_queue {
        pool_used.extend(start..start + length);
    }
    let mut free = 0;
    let tables = usize::try_from(u32_at(manager, 64)).expect("a small number");
    let first = u32_at(manager, 80) as usize;
    for table in 0..tables {
        let place = u64_at(manager, first + 8 * table);
        assert!(pool_used.insert(place), "table {place}");
        let table = blocks.get(place);
        assert!(verify_block(table));
        for chunk in 0..u32_at(table, 36) as usize {
            let chunk = &table[40 + 32 * chunk..][..32];
            let (start, count) = (u64_at(chunk, 8), u64::from(u32_at(chunk, 16)));
            let bitmap = u64_at(chunk, 24);
            let bits = (bitmap != 0).then(|| blocks.get(bitmap));
            assert!(bitmap == 0 || pool_used.insert(bitmap), "bitmap {bitmap}");
            let mut found = 0;
            for index in 0..count {
                let bit = usize::try_from(index).expect("a small number");
                let is_used = bits.is_some_and(|bits| bits[bit / 8] >> (bit % 8) & 1 != 0);
                let user = blocks.used.get(&(start + index));
                assert_eq!(is_used, user.is_some(), "block {} {user:?}", start + index);
                found += u32::from(!is_used);
            }
            assert_eq!(u32_at(chunk, 20), found, "free blocks of a chunk");
            free += u64::from(found);
        }
    }
    assert_eq!(u64_at(manager, 72), free);
    let position = u32_at(manager, 328) as usize;
    let bitmap = blocks.get(ring + u16_at(manager, position) as u64);
    for index in 0..pool_blocks {
        let bit = usize::try_from(index).expect("a small number");
        let is_used = bitmap[bit / 8] >> (bit % 8) & 1 != 0;
        let block = pool + index;
        assert_eq!(is_used, pool_used.contains(&block), "pool block {block}");
    }
}
