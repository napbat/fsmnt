//! Test volumes, and a checker that compares all trees with the bitmap.
//!
//! The checker reads the image itself, and not through the reader of the crate.

use std::collections::BTreeMap;

use fs_qnx6::{Qnx6, Qnx6NewObject, Qnx6Times, qnx6_crc32};
use fsmnt_testkit::qnx6::{EmptyQnx6, FixtureByteOrder};

pub(crate) const TIME: u32 = 1_700_000_000;

pub(crate) const NEW: Qnx6NewObject = Qnx6NewObject {
    permissions: 0o644,
    uid: 7,
    gid: 8,
    time: TIME,
    times: Qnx6Times {
        created: None,
        modified: None,
        accessed: None,
    },
};

pub(crate) const SMALL: EmptyQnx6 = EmptyQnx6 {
    byte_order: FixtureByteOrder::Little,
    block_size: 512,
    blocks: 2000,
    inodes: 128,
    reserve: 3,
};

/// Each block size and byte order, and system trees with zero to two levels.
pub(crate) const LAYOUTS: [EmptyQnx6; 5] = [
    SMALL,
    EmptyQnx6 {
        byte_order: FixtureByteOrder::Big,
        ..SMALL
    },
    EmptyQnx6 {
        byte_order: FixtureByteOrder::Big,
        block_size: 1024,
        inodes: 256,
        ..SMALL
    },
    EmptyQnx6 {
        block_size: 4096,
        blocks: 1000,
        inodes: 64,
        ..SMALL
    },
    // 2050 blocks of inodes: 17 indirect blocks, and one above them.
    EmptyQnx6 {
        blocks: 9000,
        inodes: 8200,
        ..SMALL
    },
];

/// The objects of a volume by their paths: the content of a file, the target of a
/// symbolic link, or `None` for a directory.
pub(crate) type Contents = BTreeMap<String, Option<Vec<u8>>>;

/// A tree: its size, its pointers and its levels.
struct Tree {
    size: u64,
    pointers: Vec<u32>,
    levels: u8,
}

struct Checker<'i> {
    image: &'i [u8],
    is_big: bool,
    block_size: usize,
    /// Who has each block.
    owners: Vec<Option<String>>,
}

impl Checker<'_> {
    fn number(&self, bytes: &[u8]) -> u64 {
        let digit = |value: u64, byte: &u8| value << 8 | u64::from(*byte);
        if self.is_big {
            bytes.iter().fold(0, digit)
        } else {
            bytes.iter().rev().fold(0, digit)
        }
    }

    fn word(&self, bytes: &[u8], offset: usize) -> u32 {
        u32::try_from(self.number(&bytes[offset..offset + 4])).expect("four bytes")
    }

    fn block(&self, block: u32) -> &[u8] {
        &self.image[0x3000 + block as usize * self.block_size..][..self.block_size]
    }

    fn tree(&self, bytes: &[u8], size: usize, pointers: usize, levels: usize) -> Tree {
        Tree {
            size: self.number(&bytes[size..size + 8]),
            pointers: (0..16)
                .map(|index| self.word(bytes, pointers + index * 4))
                .collect(),
            levels: bytes[levels],
        }
    }

    fn claim(&mut self, block: u32, owner: &str) {
        let place = &mut self.owners[block as usize];
        assert!(place.is_none(), "block {block}: {owner} and {place:?}");
        *place = Some(owner.to_string());
    }

    /// Takes all blocks of a tree, and returns its content. A hole gives `None`.
    fn walk(&mut self, tree: &Tree, owner: &str) -> Vec<Option<u32>> {
        let mut blocks = tree.pointers.clone();
        for _ in 0..tree.levels {
            let mut below = Vec::new();
            for block in blocks {
                if block == u32::MAX {
                    below.extend(vec![u32::MAX; self.block_size / 4]);
                } else {
                    self.claim(block, owner);
                    let bytes = self.block(block);
                    below.extend((0..self.block_size / 4).map(|index| self.word(bytes, index * 4)));
                }
            }
            blocks = below;
        }
        let count = usize::try_from(tree.size).expect("a small tree");
        let count = count.div_ceil(self.block_size);
        for block in &blocks[count.min(blocks.len())..] {
            assert_eq!(*block, u32::MAX, "{owner}: a block after the end");
        }
        assert!(blocks.len() >= count, "{owner}: too few blocks");
        let fan_out = self.block_size / 4;
        let needed = (0..6).find(|&levels| count <= 16 * fan_out.pow(levels));
        assert_eq!(Some(u32::from(tree.levels)), needed, "{owner}: levels");
        blocks.truncate(count);
        let leaf = |block: u32| (block != u32::MAX).then_some(block);
        let leaves: Vec<_> = blocks.into_iter().map(leaf).collect();
        for block in leaves.iter().flatten() {
            self.claim(*block, owner);
        }
        leaves
    }

    fn content(&self, leaves: &[Option<u32>], size: u64) -> Vec<u8> {
        let mut content = Vec::new();
        for block in leaves {
            match block {
                Some(block) => content.extend(self.block(*block)),
                None => content.extend(vec![0; self.block_size]),
            }
        }
        content.truncate(usize::try_from(size).expect("a small tree"));
        content
    }
}

/// The position of the last snapshot in the image, and its serial number.
pub(crate) fn newest(image: &[u8]) -> (usize, u64) {
    let is_big = image[0x2000] == 0x68;
    let serial = |offset: usize| {
        let bytes: [u8; 8] = image[offset + 8..offset + 16].try_into().expect("8 bytes");
        if is_big {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        }
    };
    let places = [0x2000, image.len() - 0x1000];
    let valid = places.into_iter().filter(|&place| {
        let stored: [u8; 4] = image[place + 4..place + 8].try_into().expect("4 bytes");
        let stored = if is_big {
            u32::from_be_bytes(stored)
        } else {
            u32::from_le_bytes(stored)
        };
        stored == qnx6_crc32(&image[place + 8..place + 512])
    });
    let found = valid.map(|place| (place, serial(place)));
    found
        .reduce(|first, second| if second.1 > first.1 { second } else { first })
        .expect("a superblock")
}

/// Reads the last snapshot. It panics if a block has two owners, if the bitmap does not
/// have exactly the blocks with an owner, or if a counter is wrong.
pub(crate) fn check(image: &[u8]) -> Contents {
    let (place, _) = newest(image);
    let superblock = image[place..place + 512].to_vec();
    let mut checker = Checker {
        image,
        is_big: superblock[0] == 0x68,
        block_size: 0,
        owners: Vec::new(),
    };
    let word = |checker: &Checker<'_>, offset| checker.word(&superblock, offset);
    checker.block_size = word(&checker, 48) as usize;
    let blocks = word(&checker, 60);
    checker.owners = vec![None; blocks as usize];

    let trees =
        [72, 152, 232].map(|offset| checker.tree(&superblock, offset, offset + 8, offset + 72));
    let [inodes, bitmap, long_names] = trees;
    let bitmap_leaves = checker.walk(&bitmap, "the bitmap");
    let inode_leaves = checker.walk(&inodes, "the inodes");
    // The system area has two places for each block.
    let system: Vec<_> = (0..blocks)
        .filter(|&block| checker.owners[block as usize].is_some())
        .collect();
    let half = u32::try_from(system.len()).expect("a small volume");
    for block in system {
        let other = if block < half {
            block + half
        } else {
            block - half
        };
        checker.claim(other, "the other half");
    }
    assert!(
        checker.owners[2 * half as usize..]
            .iter()
            .all(Option::is_none)
    );

    let bitmap = checker.content(&bitmap_leaves, bitmap.size);
    let table = checker.content(&inode_leaves, inodes.size);
    let name_leaves = checker.walk(&long_names, "the long names");
    let mut names = Names {
        leaves: name_leaves,
        users: BTreeMap::new(),
    };
    let mut links = BTreeMap::new();
    let mut found = Contents::new();
    walk_directory(
        &mut checker,
        &table,
        &mut names,
        (1, 1, ""),
        &mut links,
        &mut found,
    );
    for (index, leaf) in names.leaves.iter().enumerate() {
        let is_used = names.users.contains_key(&index);
        assert_eq!(leaf.is_some(), is_used, "the long name {index}");
    }

    let mut free_inodes = 0;
    for (number, record) in (1_u32..).zip(table.chunks(128)) {
        let count = checker.number(&record[34..36]);
        let is_used = record[101] & 1 != 0;
        assert_eq!(
            links.get(&number).copied(),
            is_used.then_some(count),
            "inode {number}"
        );
        free_inodes += u32::from(!is_used);
    }
    assert_eq!(word(&checker, 56), free_inodes);
    let mut free = 0;
    for (block, owner) in (0..).zip(&checker.owners) {
        let is_set = bitmap[block / 8] & (1 << (block % 8)) != 0;
        assert_eq!(is_set, owner.is_some(), "block {block}: {owner:?}");
        free += u32::from(!is_set);
    }
    assert_eq!(word(&checker, 64), free);
    compare_with_reader(image, &found);
    found
}

struct Names {
    leaves: Vec<Option<u32>>,
    /// The path that uses each long name.
    users: BTreeMap<usize, String>,
}

fn walk_directory(
    checker: &mut Checker<'_>,
    table: &[u8],
    names: &mut Names,
    (number, parent, path): (u32, u32, &str),
    links: &mut BTreeMap<u32, u64>,
    found: &mut Contents,
) {
    let record = &table[(number as usize - 1) * 128..][..128];
    let tree = checker.tree(record, 0, 36, 100);
    assert!(
        tree.size.is_multiple_of(checker.block_size as u64),
        "{path}"
    );
    let leaves = checker.walk(&tree, path);
    assert!(leaves.iter().all(Option::is_some), "{path} has a hole");
    let slots = checker.content(&leaves, tree.size);
    assert_eq!(slots[4..7], [1, b'.', 0]);
    assert_eq!(slots[36..39], [2, b'.', b'.']);
    assert_eq!(checker.word(&slots, 0), number, "{path}/.");
    assert_eq!(checker.word(&slots, 32), parent, "{path}/..");
    assert!(links.insert(number, 2).is_none(), "{path} has two names");

    for slot in slots.chunks(32).skip(2) {
        let inode = checker.word(slot, 0);
        if inode == 0 {
            continue;
        }
        let name = if slot[4] == 0xFF {
            let index = checker.word(slot, 8) as usize;
            let block = checker.block(names.leaves[index].expect("a long name"));
            let length = usize::try_from(checker.number(&block[..2])).expect("a short name");
            let name = block[2..2 + length].to_vec();
            let sum = name.iter().fold(0_u32, |sum, &byte| {
                (sum >> 1).wrapping_add(byte.into()) ^ (sum & 1) << 31
            });
            assert_eq!(
                checker.word(slot, 12),
                if sum == 0 { u32::MAX } else { sum }
            );
            assert!(length > 27);
            let other = names.users.insert(index, path.to_string());
            assert!(other.is_none(), "two uses of the long name {index}");
            name
        } else {
            slot[5..5 + usize::from(slot[4])].to_vec()
        };
        let child = format!("{path}/{}", String::from_utf8(name).expect("a valid name"));
        let record = &table[(inode as usize - 1) * 128..][..128];
        assert!(record[101] & 1 != 0, "{child} has a free inode");
        let kind = checker.number(&record[32..34]) & 0o170_000;
        if kind == 0o040_000 {
            assert!(found.insert(child.clone(), None).is_none(), "{child}");
            *links.get_mut(&number).expect("the directory") += 1;
            walk_directory(checker, table, names, (inode, number, &child), links, found);
            continue;
        }
        let tree = checker.tree(record, 0, 36, 100);
        let count = links.entry(inode).or_insert(0);
        *count += 1;
        let content = if *count == 1 {
            let leaves = checker.walk(&tree, &child);
            checker.content(&leaves, tree.size)
        } else {
            read_again(checker, &tree)
        };
        assert!(
            found.insert(child.clone(), Some(content)).is_none(),
            "{child}"
        );
    }
}

/// Reads a file whose blocks have an owner already.
fn read_again(checker: &Checker<'_>, tree: &Tree) -> Vec<u8> {
    let mut copy = Checker {
        image: checker.image,
        is_big: checker.is_big,
        block_size: checker.block_size,
        owners: vec![None; checker.owners.len()],
    };
    let leaves = copy.walk(tree, "a hard link");
    copy.content(&leaves, tree.size)
}

/// The reader of the crate must see the same.
fn compare_with_reader(image: &[u8], found: &Contents) {
    let volume = Qnx6::new(image.to_vec()).expect("open the volume");
    for (path, content) in found {
        let inode = volume.resolve_path(path.as_bytes()).expect("find the path");
        if let Some(content) = content {
            assert!(
                volume.read_file(&inode).expect("read the file") == *content,
                "{path}"
            );
        } else {
            let entries = volume.read_directory(&inode).expect("list the directory");
            let count = entries.iter().filter(|entry| !entry.is_deleted()).count();
            let prefix = format!("{path}/");
            let children = found.keys().filter(|other| {
                other
                    .strip_prefix(&prefix)
                    .is_some_and(|rest| !rest.contains('/'))
            });
            assert_eq!(count, children.count() + 2, "{path}");
        }
    }
}

/// Bytes that differ from zeros and from the bytes of another seed.
pub(crate) fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (1..=251_u8)
        .cycle()
        .map(|byte| byte ^ seed.wrapping_mul(31))
        .take(length)
        .collect()
}
