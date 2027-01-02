//! Puts entries in any order together to a tree.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use super::{FsTree, Info, MAX_DEPTH, NO_PARENT, Node, TreeMetadata, UNKNOWN, to_usize};
use crate::FsEntryFlags;

/// The parent of an entry in the root, while the tree is built.
const ROOT: u32 = u32::MAX - 1;

/// The identifiers of an entry and of its directory.
struct Link {
    id: u64,
    parent: u64,
}

/// Makes a [`FsTree`] from entries in any order.
///
/// Each entry has an identifier and the identifier of its directory. The
/// builder finds the place of each entry, also if the directories are missing
/// or hold each other.
pub struct FsTreeBuilder {
    root: u64,
    names: String,
    infos: Vec<Info>,
    links: Vec<Link>,
    unreadable: u64,
}

impl fmt::Debug for FsTreeBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsTreeBuilder")
            .field("entries", &self.links.len())
            .finish_non_exhaustive()
    }
}

impl FsTreeBuilder {
    /// Creates a builder. `root` is the identifier of the root directory, which
    /// is not an entry.
    #[must_use]
    pub fn new(root: u64) -> Self {
        Self {
            root,
            names: String::new(),
            infos: Vec::new(),
            links: Vec::new(),
            unreadable: 0,
        }
    }

    /// Adds the entry `name` of the directory `parent`. Only the `id` of a
    /// directory has a use: links to one file can have the same one.
    ///
    /// # Panics
    ///
    /// Panics if the tree has 2^32 entries or if the name has 2^32 bytes.
    pub fn add(&mut self, id: u64, parent: u64, name: &str, metadata: TreeMetadata) {
        assert!(
            u32::try_from(self.links.len()).is_ok_and(|index| index < ROOT),
            "a tree has less than 2^32 entries"
        );
        self.links.push(Link { id, parent });
        self.infos.push(Info {
            name_start: self.names.len(),
            name_length: u32::try_from(name.len()).expect("a name has less than 2^32 bytes"),
            file_id: metadata.file_id.unwrap_or(UNKNOWN),
            size: metadata.size,
            allocated: metadata.allocated.unwrap_or(UNKNOWN),
            modified: metadata.modified,
            flags: metadata.flags,
            is_dir: metadata.is_dir,
        });
        self.names.push_str(name);
    }

    /// Counts directories or records that could not be read.
    pub fn add_unreadable(&mut self, count: u64) {
        self.unreadable += count;
    }

    /// Puts the entries together.
    ///
    /// An entry becomes an [orphan](super::TreeEntry::is_orphan) if its
    /// directory is missing, if directories hold each other, or if more than
    /// 4096 directories are above it. The content of a
    /// [system file](FsEntryFlags::SYSTEM_FILE) also gets its flag.
    #[must_use]
    pub fn finish(self) -> FsTree {
        let Self {
            root,
            names,
            mut infos,
            links,
            unreadable,
        } = self;
        let mut order = Order::new(root, links, &infos);
        order.place_root();
        let root_count = order.placed.len();
        order.place_content(0);
        let first_orphan = order.placed.len();

        // The entries whose directory is missing, and then one entry of each
        // cycle and of each level that is too deep.
        for index in 0..infos.len() {
            if order.parents[index] == NO_PARENT {
                order.place_orphan(index);
            }
        }
        order.place_content(first_orphan);
        for index in 0..infos.len() {
            let start = order.placed.len();
            order.place_orphan(index);
            order.place_content(start);
        }

        let nodes = order.placed;
        for node in &nodes {
            if node.parent != NO_PARENT {
                let parent = to_usize(nodes[to_usize(node.parent)].info);
                let inherited = infos[parent].flags & FsEntryFlags::SYSTEM_FILE;
                infos[to_usize(node.info)].flags |= inherited;
            }
        }
        FsTree {
            names,
            infos,
            nodes,
            root_count,
            first_orphan,
            unreadable,
        }
    }
}

/// Sorts the entries so that each directory comes before its content, and the
/// content of one directory is together.
struct Order {
    /// The directory of each link: an index, [`ROOT`] or [`NO_PARENT`].
    parents: Vec<u32>,
    /// The first link of each directory, and the next link in the same one.
    heads: Vec<u32>,
    next: Vec<u32>,
    root_head: u32,
    is_placed: Vec<bool>,
    placed: Vec<Node>,
}

impl Order {
    fn new(root: u64, links: Vec<Link>, infos: &[Info]) -> Self {
        let count = links.len();
        let mut directories: Vec<(u64, u32)> = links
            .iter()
            .zip(infos)
            .zip(0_u32..)
            .filter(|((_, info), _)| info.is_dir)
            .map(|((link, _), index)| (link.id, index))
            .collect();
        directories.sort_unstable();

        let parents: Vec<u32> = links
            .iter()
            .map(|link| {
                if link.parent == root {
                    return ROOT;
                }
                let first = directories.partition_point(|(id, _)| *id < link.parent);
                match directories.get(first) {
                    Some((id, index)) if *id == link.parent => *index,
                    _ => NO_PARENT,
                }
            })
            .collect();

        drop((links, directories));

        let mut heads = vec![NO_PARENT; count];
        let mut next = vec![NO_PARENT; count];
        let mut root_head = NO_PARENT;
        // In reverse, so that each list has the order of the links.
        for (index, parent) in parents.iter().enumerate().rev() {
            let head = match *parent {
                NO_PARENT => continue,
                ROOT => &mut root_head,
                parent => &mut heads[to_usize(parent)],
            };
            next[index] = core::mem::replace(head, to_u32(index));
        }

        Self {
            parents,
            heads,
            next,
            root_head,
            is_placed: vec![false; count],
            placed: Vec::with_capacity(count),
        }
    }
    /// Places the content of the root.
    fn place_root(&mut self) {
        self.place_list(self.root_head, NO_PARENT);
    }

    /// Places the link `index` without a parent, if it has no place yet.
    fn place_orphan(&mut self, index: usize) {
        if !self.is_placed[index] {
            self.place(index, NO_PARENT);
        }
    }

    /// Places the content of each directory from `start` to the end, level by
    /// level.
    fn place_content(&mut self, start: usize) {
        let mut level_end = self.placed.len();
        let mut depth = 0;
        let mut index = start;
        while index < self.placed.len() {
            if index == level_end {
                level_end = self.placed.len();
                depth += 1;
            }
            if depth < MAX_DEPTH {
                let first_child = self.placed.len();
                let info = to_usize(self.placed[index].info);
                self.place_list(self.heads[info], to_u32(index));
                let child_count = self.placed.len() - first_child;
                let place = &mut self.placed[index];
                place.first_child = to_u32(first_child);
                place.child_count = to_u32(child_count);
            }
            index += 1;
        }
    }

    /// Places each link of the list that starts at `head`.
    fn place_list(&mut self, head: u32, parent: u32) {
        let mut link = head;
        while link != NO_PARENT {
            let index = to_usize(link);
            // A directory in a cycle can have its place already.
            if !self.is_placed[index] {
                self.place(index, parent);
            }
            link = self.next[index];
        }
    }

    fn place(&mut self, index: usize, parent: u32) {
        self.is_placed[index] = true;
        self.placed.push(Node {
            info: to_u32(index),
            parent,
            first_child: 0,
            child_count: 0,
        });
    }
}

fn to_u32(index: usize) -> u32 {
    u32::try_from(index).expect("`add` limits the number of entries")
}
