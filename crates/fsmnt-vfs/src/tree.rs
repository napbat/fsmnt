//! All files and directories of a volume, in memory.

mod build;
mod walk;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};

use crate::FsEntryFlags;

pub use build::FsTreeBuilder;
#[cfg(feature = "std")]
pub(crate) use walk::DirectoryPlaces;
pub use walk::read_directories;

/// The largest number of directories above an entry.
pub(crate) const MAX_DEPTH: usize = 4096;
/// The parent of an entry that no directory holds.
const NO_PARENT: u32 = u32::MAX;

/// What a tree knows about one entry, apart from its name and its place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeMetadata {
    /// The identifier of the file in its filesystem, such as the inode or the
    /// NTFS record number. Entries with the same identifier are links to one
    /// file.
    pub file_id: Option<u64>,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// The length of the content, in bytes.
    pub size: u64,
    /// The bytes that the file uses on the disk, or `None` if the filesystem
    /// does not tell. It differs from `size` for a compressed or sparse file,
    /// for alternate streams, and because a disk has clusters.
    pub allocated: Option<u64>,
    /// The time of the last change of the content.
    pub modified: Option<DateTime<Utc>>,
    /// Special properties of the entry.
    pub flags: FsEntryFlags,
}

/// The name and the metadata of an entry. A volume can have millions of them,
/// so the fields that [`TreeMetadata`] has as an `Option` are plain numbers.
struct Info {
    name_start: usize,
    name_length: u32,
    file_id: u64,
    size: u64,
    allocated: u64,
    modified: Option<DateTime<Utc>>,
    flags: FsEntryFlags,
    is_dir: bool,
}

/// Stands for `None` in [`Info`]. No filesystem has such a file number or size.
const UNKNOWN: u64 = u64::MAX;

/// The place of an entry.
struct Node {
    /// The index in [`FsTree::infos`].
    info: u32,
    parent: u32,
    first_child: u32,
    child_count: u32,
}

/// All files and directories of a volume, in memory.
///
/// [`TargetFilesystem::tree`](crate::TargetFilesystem::tree) makes it. It is
/// for a program that needs the whole volume at one time, for example to add
/// up the disk usage or to search for names.
///
/// Each directory comes before its content. A program can thus add a value to
/// the directories above it in one pass over [`entries`](Self::entries) in
/// reverse.
pub struct FsTree {
    names: String,
    /// In the order in which the filesystem gave the entries.
    infos: Vec<Info>,
    /// The content of the root, then each directory level, then the orphans.
    nodes: Vec<Node>,
    root_count: usize,
    first_orphan: usize,
    unreadable: u64,
}

impl fmt::Debug for FsTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsTree")
            .field("entries", &self.nodes.len())
            .field("orphans", &(self.nodes.len() - self.first_orphan))
            .field("unreadable", &self.unreadable)
            .finish_non_exhaustive()
    }
}

impl FsTree {
    /// Returns the number of entries. The root is not an entry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns whether the volume has no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns the number of directories or file records that could not be
    /// read. Their content is missing in the tree.
    #[must_use]
    pub fn unreadable(&self) -> u64 {
        self.unreadable
    }

    /// Returns the entry with this [index](TreeEntry::index).
    #[must_use]
    pub fn get(&self, index: usize) -> Option<TreeEntry<'_>> {
        (index < self.nodes.len()).then_some(TreeEntry { tree: self, index })
    }

    /// Returns all entries. Each directory comes before its content.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = TreeEntry<'_>> + ExactSizeIterator {
        self.range(0, self.nodes.len())
    }

    /// Returns the content of the root.
    pub fn root(&self) -> impl DoubleEndedIterator<Item = TreeEntry<'_>> + ExactSizeIterator {
        self.range(0, self.root_count)
    }

    /// Returns the entry with this path below the root. The separator is `/`.
    ///
    /// The name of a file can differ from the path only in upper and lower case,
    /// as NTFS and FAT permit it. A name that is equal comes first.
    ///
    /// The root has no name and no metadata, so it is not an entry, and an empty path gives
    /// `None`. To list a directory that can be the root, use [`list`](Self::list).
    #[must_use]
    pub fn find(&self, path: &str) -> Option<TreeEntry<'_>> {
        let mut names = path.split('/').filter(|name| !name.is_empty());
        let first = child_with_name(self.root(), names.next()?)?;
        names.try_fold(first, |entry, name| child_with_name(entry.children(), name))
    }

    /// Returns the content of the directory with this path, as [`find`](Self::find) finds it.
    /// An empty path is the root. A file has no content.
    #[must_use]
    pub fn list(
        &self,
        path: &str,
    ) -> Option<impl DoubleEndedIterator<Item = TreeEntry<'_>> + ExactSizeIterator> {
        if path.split('/').all(str::is_empty) {
            return Some(self.range(0, self.root_count));
        }
        let node = self.find(path)?.node();
        Some(self.range(to_usize(node.first_child), to_usize(node.child_count)))
    }

    /// Calls `visit` with the path of each entry below the root, and with the
    /// entry. The content of a directory follows the directory.
    ///
    /// The path separator is `/`, and a path has none at the start. Orphans
    /// have no path: use [`entries`](Self::entries) to find them.
    ///
    /// # Errors
    ///
    /// Returns the first error of `visit`.
    pub fn for_each_path<E>(
        &self,
        mut visit: impl FnMut(&str, TreeEntry<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut path = String::new();
        // The rest of each open directory, and the length of its path.
        let mut open = vec![(0..self.root_count, 0)];
        while let Some((rest, prefix)) = open.last_mut() {
            path.truncate(*prefix);
            let Some(index) = rest.next() else {
                open.pop();
                continue;
            };
            let entry = TreeEntry { tree: self, index };
            path.push_str(entry.name());
            visit(&path, entry)?;
            let node = entry.node();
            if node.child_count > 0 {
                path.push('/');
                let first = to_usize(node.first_child);
                open.push((first..first + to_usize(node.child_count), path.len()));
            }
        }
        Ok(())
    }

    fn range(
        &self,
        start: usize,
        count: usize,
    ) -> impl DoubleEndedIterator<Item = TreeEntry<'_>> + ExactSizeIterator {
        (start..start + count).map(|index| TreeEntry { tree: self, index })
    }
}

/// One file or directory of a [`FsTree`].
#[derive(Clone, Copy)]
pub struct TreeEntry<'t> {
    tree: &'t FsTree,
    index: usize,
}

impl fmt::Debug for TreeEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeEntry")
            .field("index", &self.index)
            .field("name", &self.name())
            .field("metadata", &self.metadata())
            .finish_non_exhaustive()
    }
}

impl<'t> TreeEntry<'t> {
    fn node(self) -> &'t Node {
        &self.tree.nodes[self.index]
    }

    /// Returns the position in [`FsTree::entries`]. A program can use it as the
    /// index of its own table.
    #[must_use]
    pub fn index(self) -> usize {
        self.index
    }

    fn info(self) -> &'t Info {
        &self.tree.infos[to_usize(self.node().info)]
    }

    /// Returns the name in its directory.
    #[must_use]
    pub fn name(self) -> &'t str {
        let info = self.info();
        &self.tree.names[info.name_start..][..to_usize(info.name_length)]
    }

    /// Returns the metadata of the entry.
    #[must_use]
    pub fn metadata(self) -> TreeMetadata {
        let info = self.info();
        let known = |value| (value != UNKNOWN).then_some(value);
        TreeMetadata {
            file_id: known(info.file_id),
            is_dir: info.is_dir,
            size: info.size,
            allocated: known(info.allocated),
            modified: info.modified,
            flags: info.flags,
        }
    }

    /// Returns the directory that holds the entry. It is `None` in the root,
    /// and for an entry whose directory does not exist.
    #[must_use]
    pub fn parent(self) -> Option<Self> {
        let parent = self.node().parent;
        (parent != NO_PARENT).then_some(Self {
            tree: self.tree,
            index: to_usize(parent),
        })
    }

    /// Returns the content of a directory.
    pub fn children(self) -> impl DoubleEndedIterator<Item = Self> + ExactSizeIterator {
        let node = self.node();
        self.tree
            .range(to_usize(node.first_child), to_usize(node.child_count))
    }

    /// Returns whether no path from the root leads to the entry.
    ///
    /// Its directory does not exist. The reason is damage, or a change of the
    /// volume while the tree was read.
    #[must_use]
    pub fn is_orphan(self) -> bool {
        self.index >= self.tree.first_orphan
    }

    /// Returns the names from the root to the entry, with `/` between them. For
    /// an orphan, the path starts at the first directory that is missing.
    #[must_use]
    pub fn path(self) -> String {
        let mut names = vec![self.name()];
        let mut entry = self;
        while let Some(parent) = entry.parent() {
            names.push(parent.name());
            entry = parent;
        }
        names.reverse();
        names.join("/")
    }
}

fn child_with_name<'t>(
    children: impl Iterator<Item = TreeEntry<'t>>,
    name: &str,
) -> Option<TreeEntry<'t>> {
    let mut similar = None;
    for child in children {
        if child.name() == name {
            return Some(child);
        }
        let lower = |text: &str| {
            text.chars()
                .flat_map(char::to_lowercase)
                .collect::<Vec<_>>()
        };
        if similar.is_none()
            && child.name().len() == name.len()
            && lower(child.name()) == lower(name)
        {
            similar = Some(child);
        }
    }
    similar
}

fn to_usize(value: u32) -> usize {
    usize::try_from(value).expect("the supported platforms have a 32-bit address space at least")
}

#[cfg(all(test, feature = "std"))]
mod tests;
