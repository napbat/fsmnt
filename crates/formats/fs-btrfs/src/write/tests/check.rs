//! Checks all trees of a volume against each other, as `btrfs check` does.

use std::collections::{BTreeMap, BTreeSet};

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_testkit::{SharedImage, checked_locks};

use crate::item::raw::{RawInodeItem, RawRootItemLegacy};
use crate::item::{name_hash, parse_directory_entries};
use crate::tree::BlockPointer;
use crate::write::BtrfsWriter;
use crate::write::space::visit_reserved;
use crate::write::state::View;
use crate::write::{extents, layout, superblock, tree};
use crate::{Btrfs, BtrfsFileType, DiskKey};
use zerocopy::FromBytes;

type Key = (u64, u8, u64);

/// Who uses an extent: the kind of the reference, and its numbers.
type User = (u8, u64, u64, u64);

#[derive(Default)]
struct Extent {
    length: u64,
    users: BTreeMap<User, u64>,
    references: u64,
    is_full: bool,
    is_data: bool,
}

struct Checker<'a> {
    view: View<'a>,
    node: u64,
    /// What the extent tree has.
    extents: BTreeMap<u64, Extent>,
    /// What the other trees use.
    used: BTreeMap<u64, Extent>,
    /// The items of each tree.
    trees: BTreeMap<u64, BTreeMap<Key, Vec<u8>>>,
}

fn key_of(key: DiskKey) -> Key {
    (key.object_id, key.item_type, key.offset)
}

impl Checker<'_> {
    fn add_user(&mut self, logical: u64, length: u64, is_data: bool, user: User) -> bool {
        let is_new = !self.used.contains_key(&logical);
        let extent = self.used.entry(logical).or_default();
        assert!(
            is_new || extent.length == length,
            "two lengths of {logical}"
        );
        extent.length = length;
        extent.is_data = is_data;
        *extent.users.entry(user).or_default() += 1;
        is_new
    }

    /// Reads a tree, and counts the users of its blocks one time for each block.
    fn walk(&mut self, tree: u64) {
        let root = self.view.root(tree).unwrap();
        let mut items = BTreeMap::new();
        let first = self.add_user(root.logical, self.node, false, (176, tree, 0, 0));
        self.visit(tree, root.pointer(), first, &mut items);
        self.trees.insert(tree, items);
    }

    fn visit(
        &mut self,
        tree: u64,
        pointer: BlockPointer,
        counts: bool,
        items: &mut BTreeMap<Key, Vec<u8>>,
    ) {
        let block = self.view.block(&pointer, tree).unwrap().to_vec();
        let owner = layout::owner(&block);
        let is_full = self
            .extents
            .get(&pointer.logical)
            .is_some_and(|extent| extent.is_full);
        if layout::level(&block) > 0 || layout::count(&block) > 0 {
            assert!(layout::count(&block) > 0, "an empty node");
        }
        for slot in 0..layout::count(&block) {
            let key = layout::key(&block, slot);
            if layout::level(&block) > 0 {
                let child = View::child(&block, slot);
                let user = if is_full {
                    (182, pointer.logical, 0, 0)
                } else {
                    (176, owner, 0, 0)
                };
                let first = counts && self.add_user(child.logical, self.node, false, user);
                self.visit(tree, child, first, items);
                continue;
            }
            let data = layout::item(&block, slot);
            assert!(items.insert(key_of(key), data.to_vec()).is_none());
            if let Some((target, offset)) = tree::data_extent(key, data).unwrap()
                && counts
            {
                let user = if is_full {
                    (184, pointer.logical, 0, 0)
                } else {
                    (178, owner, key.object_id, offset)
                };
                self.add_user(target.logical, target.length, true, user);
            }
        }
    }

    /// Reads the extent tree.
    fn read_extents(&mut self) {
        for (&(logical, kind, offset), item) in &self.trees[&2] {
            match kind {
                168 | 169 => {
                    let extent = self.extents.entry(logical).or_default();
                    let flags = le_u64(item, 16);
                    extent.references = le_u64(item, 0);
                    extent.is_data = flags & 1 != 0;
                    extent.is_full = flags & 0x100 != 0;
                    extent.length = if kind == 168 { offset } else { self.node };
                    let mut at = if kind == 168 && !extent.is_data {
                        42
                    } else {
                        24
                    };
                    let mut last = (0, 0);
                    while at < item.len() {
                        let number = |index: usize| le_u64(item, at + 1 + index * 8);
                        let (user, count, size) = match item[at] {
                            kind @ (176 | 182) => ((kind, number(0), 0, 0), 1, 9),
                            178 => {
                                let user = (178, number(0), number(1), number(2));
                                (user, le_u32(item, at + 25).into(), 29)
                            }
                            184 => ((184, number(0), 0, 0), le_u32(item, at + 9).into(), 13),
                            kind => panic!("the kind {kind} in an extent item"),
                        };
                        let order = match user.0 {
                            178 => hash(user.1, user.2, user.3),
                            _ => user.1,
                        };
                        assert!(
                            user.0 > last.0 || order < last.1,
                            "the order of the users of {logical}"
                        );
                        last = (user.0, order);
                        assert!(extent.users.insert(user, count).is_none());
                        at += size;
                    }
                }
                176 | 182 => {
                    let extent = self.extents.get_mut(&logical).unwrap();
                    assert!(extent.users.insert((kind, offset, 0, 0), 1).is_none());
                }
                178 => {
                    let user = (178, le_u64(item, 0), le_u64(item, 8), le_u64(item, 16));
                    let extent = self.extents.get_mut(&logical).unwrap();
                    assert!(extent.users.insert(user, le_u32(item, 24).into()).is_none());
                }
                184 => {
                    let extent = self.extents.get_mut(&logical).unwrap();
                    let user = (184, offset, 0, 0);
                    assert!(extent.users.insert(user, le_u32(item, 0).into()).is_none());
                }
                192 => {}
                _ => panic!("the kind {kind} in the extent tree"),
            }
        }
    }

    fn compare_extents(&self) {
        for (logical, used) in &self.used {
            let Some(extent) = self.extents.get(logical) else {
                panic!("the extent {logical} is missing: {:?}", used.users);
            };
            assert_eq!(extent.length, used.length, "the length of {logical}");
            assert_eq!(extent.is_data, used.is_data, "the kind of {logical}");
            assert_eq!(extent.users, used.users, "the users of {logical}");
            let count: u64 = used.users.values().sum();
            assert_eq!(extent.references, count, "the count of {logical}");
        }
        for (logical, extent) in &self.extents {
            let is_known = self.used.contains_key(logical);
            assert!(is_known, "nobody uses {logical}: {:?}", extent.users);
        }
        let mut end = 0;
        for (&logical, extent) in &self.extents {
            assert!(logical >= end, "two extents at {logical}");
            end = logical + extent.length;
        }
    }

    /// Compares the groups, the free space and the devices with the chunks.
    fn check_space(&self) {
        let groups = self.trees.get(&11).unwrap_or(&self.trees[&2]);
        let mut all_used = 0;
        let mut on_devices: BTreeMap<u64, u64> = BTreeMap::new();
        let mut device_extents = self.trees[&4].clone();
        device_extents.retain(|key, _| key.1 == 204);
        let mut count = 0;
        self.view.io.visit_chunks(&mut |chunk| {
            count += 1;
            let end = chunk.logical + chunk.length;
            let item = &groups[&(chunk.logical, 192, chunk.length)];
            let inside = self.extents.range(chunk.logical..end);
            let used: u64 = inside.clone().map(|(_, extent)| extent.length).sum();
            assert_eq!(le_u64(item, 0), used, "the group {}", chunk.logical);
            assert_eq!(le_u64(item, 16), chunk.flags);
            all_used += used;
            for (&logical, extent) in inside.clone() {
                let kind = if extent.is_data { 1 } else { 6 };
                assert_ne!(chunk.flags & kind, 0, "the kind of the group of {logical}");
                assert!(logical + extent.length <= end);
                visit_reserved(chunk, &mut |reserved| {
                    assert!(
                        logical >= reserved.end() || logical + extent.length <= reserved.logical,
                        "{logical} is at a superblock"
                    );
                });
            }
            for stripe in &chunk.stripes {
                let (id, _) = self.view.io.device(stripe.device).unwrap();
                let item = device_extents.remove(&(id, 204, stripe.offset)).unwrap();
                assert_eq!(le_u64(&item, 16), chunk.logical);
                assert_eq!(le_u64(&item, 24), chunk.stripe_length());
                *on_devices.entry(id).or_default() += chunk.stripe_length();
            }
            if let Some(tree) = self.trees.get(&10) {
                let mut free = Vec::new();
                let mut start = chunk.logical;
                for (&logical, extent) in inside {
                    if logical > start {
                        free.push((start, logical - start));
                    }
                    start = logical + extent.length;
                }
                if end > start {
                    free.push((start, end - start));
                }
                let items = tree.range((chunk.logical, 0, 0)..(end, 0, 0));
                let sector = self.view.io.geometry().sector();
                let mut found: Vec<(u64, u64)> = Vec::new();
                for (key, item) in items {
                    if key.1 == 199 {
                        found.push((key.0, key.2));
                    }
                    for bit in 0..item.len() as u64 * 8 {
                        let byte = item[usize::try_from(bit / 8).unwrap()];
                        if key.1 != 200 || byte >> (bit % 8) & 1 == 0 {
                            continue;
                        }
                        let logical = key.0 + bit * sector;
                        match found.last_mut() {
                            Some((start, length)) if *start + *length == logical => {
                                *length += sector;
                            }
                            _ => found.push((logical, sector)),
                        }
                    }
                }
                assert_eq!(found, free, "the free space of {}", chunk.logical);
                let info = &tree[&(chunk.logical, 198, chunk.length)];
                assert_eq!(le_u32(info, 0) as usize, free.len());
            }
        });
        assert!(device_extents.is_empty());
        let group_items = groups.keys().filter(|key| key.1 == 192).count();
        assert_eq!(group_items, count);
        for (&(_, kind, id), item) in &self.trees[&3] {
            if kind == 216 {
                assert_eq!(le_u64(item, 16), on_devices.get(&id).copied().unwrap_or(0));
            }
        }
        let used = self.view.state.superblock.used().unwrap();
        assert_eq!(used, all_used, "the used bytes of the superblock");
    }

    /// Checks that the checksums are for data, one time for each sector.
    fn check_checksums(&self) -> BTreeSet<u64> {
        let geometry = self.view.io.geometry();
        let mut sectors = BTreeSet::new();
        for (&(_, _, logical), item) in &self.trees[&7] {
            let count = item.len() / geometry.checksum.size();
            for index in 0..count as u64 {
                let sector = logical + index * geometry.sector();
                assert!(sectors.insert(sector), "two checksums of {sector}");
                let extent = self.extents.range(..=sector).next_back();
                let is_data = extent.is_some_and(|(logical, extent)| {
                    extent.is_data && sector < logical + extent.length
                });
                assert!(is_data, "a checksum of free space at {sector}");
            }
        }
        sectors
    }

    /// Checks the extents of a file, and the numbers of its inode for them.
    fn check_extents(&self, tree: u64, sums: &BTreeSet<u64>, inode: u64, raw: &RawInodeItem) {
        let items = &self.trees[&tree];
        let geometry = self.view.io.geometry();
        let has_sums = raw.flags.get() & 1 == 0;
        let (mut bytes, mut end) = (0, 0);
        for (key, item) in items.range((inode, 108, 0)..(inode, 109, 0)) {
            assert!(key.2 >= end, "two extents at {} of {inode}", key.2);
            if item[extents::KIND] == extents::INLINE {
                bytes += le_u64(item, 8);
                // With `no_holes`, a hole can come after the data.
                assert!(geometry.no_holes || raw.size.get() <= geometry.sector());
                end = geometry.sector();
                continue;
            }
            assert!(
                geometry.no_holes || key.2 == end,
                "a hole at {end} of {inode} has no item"
            );
            let length = le_u64(item, 45);
            end = key.2 + length;
            let logical = le_u64(item, extents::LOGICAL);
            if logical == 0 {
                continue;
            }
            bytes += length;
            let start = logical + le_u64(item, extents::OFFSET);
            let is_plain = item[16..20] == [0; 4] && item[extents::KIND] == 1;
            if is_plain {
                for sector in (start..start + length).step_by(geometry.sector_size) {
                    assert_eq!(sums.contains(&sector), has_sums, "checksum of {sector}");
                }
            }
        }
        assert_eq!(raw.allocated_bytes.get(), bytes, "the bytes of {inode}");
        let file_end = raw.size.get().next_multiple_of(geometry.sector());
        assert!(geometry.no_holes || end >= file_end || raw.size.get() == 0);
    }

    /// Checks the inodes, names and extents of a subvolume. Returns the number of inodes
    /// without a name.
    fn check_files(&self, tree: u64, sums: &BTreeSet<u64>) -> usize {
        let items = &self.trees[&tree];
        let inodes: Vec<(u64, RawInodeItem)> = items
            .iter()
            .filter(|(key, _)| key.1 == 1)
            .map(|(key, item)| (key.0, RawInodeItem::read_from_bytes(item).unwrap()))
            .collect();
        // For each name: the directory, the index and the name.
        let mut names: BTreeMap<u64, BTreeSet<(u64, u64, Vec<u8>)>> = BTreeMap::new();
        let mut references: BTreeMap<u64, BTreeSet<(u64, u64, Vec<u8>)>> = BTreeMap::new();
        let mut hashed = BTreeSet::new();
        let mut sizes: BTreeMap<u64, u64> = BTreeMap::new();
        for (&(object, kind, offset), item) in items {
            let key = DiskKey {
                object_id: object,
                item_type: kind,
                offset,
            };
            match kind {
                84 | 96 => {
                    for entry in parse_directory_entries(key, item).unwrap() {
                        *sizes.entry(object).or_default() += entry.name.len() as u64;
                        let target = (object, entry.name.clone(), entry.location);
                        if kind == 84 {
                            assert_eq!(name_hash(&entry.name), offset);
                            assert!(hashed.insert(format!("{target:?}")));
                            continue;
                        }
                        // The index comes after the hash.
                        assert!(hashed.remove(&format!("{target:?}")), "{target:?}");
                        if entry.location.item_type == 132 {
                            continue;
                        }
                        let child = entry.location.object_id;
                        let found = inodes.iter().find(|(inode, _)| *inode == child);
                        let raw = found.unwrap_or_else(|| panic!("no inode {child}")).1;
                        let file_type = crate::write::inode::file_type(&raw);
                        assert_eq!(entry.file_type, file_type);
                        names
                            .entry(child)
                            .or_default()
                            .insert((object, offset, entry.name));
                    }
                }
                12 | 13 => {
                    let header = if kind == 12 { 10 } else { 18 };
                    let mut rest = &item[..];
                    while !rest.is_empty() {
                        let end = header + usize::from(le_u16(rest, header - 2));
                        let parent = if kind == 12 { offset } else { le_u64(rest, 0) };
                        let index = le_u64(rest, header - 10);
                        let name = rest[header..end].to_vec();
                        if object != 256 {
                            let set = references.entry(object).or_default();
                            assert!(set.insert((parent, index, name)));
                        }
                        rest = &rest[end..];
                    }
                }
                _ => {}
            }
        }
        assert!(hashed.is_empty(), "names without an index: {hashed:?}");
        assert_eq!(names, references, "the names of the inodes of {tree}");
        for (inode, raw) in &inodes {
            let is_directory = crate::write::inode::file_type(raw) == BtrfsFileType::Directory;
            let count = names.get(inode).map_or(0, BTreeSet::len);
            if *inode != 256 {
                let is_orphan = items.contains_key(&(u64::MAX - 4, 48, *inode));
                let expected = if is_directory { count.min(1) } else { count };
                assert_ne!(count > 0, is_orphan, "the inode {inode} has no name");
                assert_eq!(raw.link_count.get() as usize, expected, "links of {inode}");
            }
            if is_directory {
                let size = sizes.get(inode).copied().unwrap_or(0);
                assert_eq!(raw.size.get(), size, "the size of the directory {inode}");
                continue;
            }
            self.check_extents(tree, sums, *inode, raw);
        }
        items.keys().filter(|key| key.1 == 48).count()
    }
}

fn hash(root: u64, inode: u64, offset: u64) -> u64 {
    let crc = |state, value: u64| fsmnt_parser_core::crc32c_update(state, &value.to_le_bytes());
    u64::from(crc(!0, root)) << 31 ^ u64::from(crc(crc(!0, inode), offset))
}

/// Checks that all copies of each tree block and all superblocks are equal.
fn check_copies(writer: &BtrfsWriter<SharedImage>, checker: &Checker<'_>, is_closed: bool) {
    let volume = &writer.volume;
    for (&logical, extent) in &checker.extents {
        let size = usize::try_from(extent.length).unwrap();
        let copies = volume.map(logical).unwrap().places().len();
        let read = |copy| {
            let mut bytes = vec![0; size];
            volume.read_copy(logical, &mut bytes, copy).unwrap();
            bytes
        };
        let first = read(0);
        assert!(
            (1..copies).all(|copy| read(copy) == first),
            "copies of {logical}"
        );
    }
    for (index, device) in volume.devices.iter().enumerate() {
        let item = checker.view.state.superblock.device(index).unwrap();
        for place in superblock::places(item.total_bytes.get()) {
            let bytes = superblock::read_raw(device, place).unwrap();
            let parsed = crate::BtrfsSuperblock::from_bytes_at(&bytes, place).unwrap();
            let generation = checker.view.state.generation - 1;
            if !is_closed && parsed.generation() + 1 == generation {
                // The crash was between two superblocks.
                continue;
            }
            assert_eq!(parsed.generation(), generation);
            // `format` leaves the list of old roots empty.
            assert!(
                generation == 1
                    || parsed.root_backups().iter().any(|backup| {
                        backup.root_tree().generation() == generation
                            && backup.root_tree().logical() == parsed.root()
                    })
            );
        }
    }
}

/// Panics if the volume has an error. Returns the subvolumes that have files without a
/// name, which a crash, a removal of an open file, or a snapshot of it leaves.
pub(super) fn check(images: &[SharedImage]) -> Vec<u64> {
    inspect(images, true)
}

/// Does the same after a crash, which can leave superblocks of two transactions.
pub(super) fn check_crashed(images: &[SharedImage]) {
    inspect(images, false);
}

fn inspect(images: &[SharedImage], is_closed: bool) -> Vec<u64> {
    // The reader of this crate also opens it.
    Btrfs::from_devices(images.to_vec()).unwrap();
    let writer = BtrfsWriter::new(images.to_vec(), checked_locks()).unwrap();
    let metadata = writer.metadata.share();
    let view = metadata.view(&writer.volume);
    let mut checker = Checker {
        view,
        node: writer.volume.geometry.node(),
        extents: BTreeMap::new(),
        used: BTreeMap::new(),
        trees: BTreeMap::new(),
    };
    checker.walk(2);
    checker.used.clear();
    checker.read_extents();
    for tree in [1, 2, 3] {
        checker.walk(tree);
    }
    let roots: Vec<(Key, Vec<u8>)> = checker.trees[&1]
        .iter()
        .filter(|(key, _)| key.1 == 132 && key.0 != 2)
        .map(|(key, item)| (*key, item.clone()))
        .collect();
    for (key, item) in &roots {
        let raw = RawRootItemLegacy::read_from_prefix(item).unwrap().0;
        assert!(raw.last_snapshot.get() <= metadata.generation);
        checker.walk(key.0);
    }
    checker.compare_extents();
    checker.check_space();
    let sums = checker.check_checksums();
    let mut orphans = Vec::new();
    for (key, _) in &roots {
        if (key.0 == 5 || (256..1 << 60).contains(&key.0)) && checker.check_files(key.0, &sums) > 0
        {
            orphans.push(key.0);
        }
    }
    check_copies(&writer, &checker, is_closed);
    orphans
}
