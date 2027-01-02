//! The names that the deleted files had.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::{
    OutOfMemory, TryMap, sort_by, sort_by_key, try_collect, try_push, try_to_vec, try_zeroed,
};

use super::journal::Journal;
use super::{Directory, Lost, unless_damaged};
use crate::checksum::{ChecksumState, verify_dir_block};
use crate::error::Result;
use crate::ext::Ext;
use crate::io::{Read, Seek, SeekFrom};

const ROOT: u32 = 2;
/// The largest number of directories above a file.
const MAX_DEPTH: usize = 4096;
/// The bytes of an entry before its name.
const HEADER: usize = 8;
/// The checksum at the end of a block looks like an entry with this type.
const LARGEST_TYPE: u8 = 7;

/// A block of a directory.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirectoryBlock {
    pub(super) block: u64,
    pub(super) is_first: bool,
    pub(super) directory: Directory,
    /// Whether some blocks can have an index in place of names.
    pub(super) is_indexed: bool,
}

/// An entry of a block.
struct Entry<'a> {
    inode: u32,
    name: &'a [u8],
    /// Whether it is in the unused part of another entry.
    is_removed: bool,
}

/// A name of an inode, and where it was.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Name {
    inode: u32,
    directory: Directory,
    bytes: Vec<u8>,
}

/// A path, and whether a directory above it is not known.
type Path = (Vec<u8>, bool);

/// The names of all files.
pub(super) struct Names {
    paths: Vec<Path>,
    others: Vec<(u32, Path)>,
}

impl Names {
    pub(super) fn path(&self, index: usize) -> Result<Path> {
        let (path, is_orphan) = &self.paths[index];
        Ok((try_to_vec(path)?, *is_orphan))
    }

    /// Returns the names of inodes that a file uses now, and the names without an inode.
    /// Their number is 0.
    pub(super) fn into_others(self) -> Result<Vec<(u32, Vec<u8>, bool)>> {
        let mut names = Vec::new();
        for (inode, (path, is_orphan)) in self.others {
            try_push(&mut names, (inode, path, is_orphan))?;
        }
        Ok(names)
    }
}

/// Calls `visit` with each entry of a block that holds names.
fn for_each_entry(
    ext: &Ext,
    block: &[u8],
    visit: &mut impl FnMut(Entry<'_>) -> Result<()>,
) -> Result<()> {
    let mut offset = 0;
    while offset + HEADER <= block.len() {
        let length = record_length(block, offset);
        let end = offset + length;
        if length < HEADER || !length.is_multiple_of(4) || end > block.len() {
            return Ok(());
        }
        let entry = entry(ext, block, offset, end);
        let mut unused = offset + HEADER;
        if let Some((inode, name)) = entry {
            unused += name.len().next_multiple_of(4);
            visit(Entry {
                inode,
                name,
                // The first entry of a block has no one before it that can take its space.
                is_removed: inode == 0,
            })?;
        }
        // Linux adds the space of a removed entry to the one before it.
        while unused + HEADER <= end {
            let removed_end = unused + record_length(block, unused);
            let is_possible = removed_end <= block.len() && record_length(block, unused) > HEADER;
            match entry_of_user(ext, block, unused, removed_end).filter(|_| is_possible) {
                Some((inode, name)) if unused + HEADER + name.len() <= end => {
                    unused += HEADER + name.len().next_multiple_of(4);
                    visit(Entry {
                        inode,
                        name,
                        is_removed: true,
                    })?;
                }
                _ => unused += 4,
            }
        }
        offset = end;
    }
    Ok(())
}

/// Returns the length of an entry. In a block of 64 KiB, two values mean the whole block.
fn record_length(block: &[u8], offset: usize) -> usize {
    match le_u16(block, offset + 4) {
        0 | 0xFFFF if block.len() == 1 << 16 => block.len(),
        length => length.into(),
    }
}

/// Returns the inode and the name of the entry from `offset` to `end`.
fn entry<'a>(ext: &Ext, block: &'a [u8], offset: usize, end: usize) -> Option<(u32, &'a [u8])> {
    let inode = le_u32(block, offset);
    let (length, kind) = if ext.has_filetype() {
        (usize::from(block[offset + 6]), block[offset + 7])
    } else {
        (usize::from(le_u16(block, offset + 6)), 0)
    };
    let name = block.get(offset + HEADER..end)?.get(..length)?;
    let is_valid = inode <= ext.inodes_count
        && kind <= LARGEST_TYPE
        && (1..=255).contains(&length)
        && !name.contains(&0)
        && !name.contains(&b'/');
    is_valid.then_some((inode, name))
}

/// Does the same as [`entry`] for bytes that do not have to be an entry.
fn entry_of_user<'a>(
    ext: &Ext,
    block: &'a [u8],
    offset: usize,
    end: usize,
) -> Option<(u32, &'a [u8])> {
    let (inode, name) = entry(ext, block, offset, end)?;
    let has_type = !ext.has_filetype() || block[offset + 7] != 0;
    let is_valid = has_type
        && (end - offset).is_multiple_of(4)
        && (inode == 0 || inode >= ext.first_inode)
        && name != b"."
        && name != b"..";
    is_valid.then_some((inode, name))
}

/// Whether the first entries of a block are the ones of a new directory. Returns its inode.
fn first_block_of(block: &[u8]) -> Option<u32> {
    let is_first = le_u16(block, 4) == 12
        && le_u16(block, 6) & 0xFF == 1
        && block[8..12] == *b".\0\0\0"
        && le_u16(block, 18) & 0xFF == 2
        && block[20..22] == *b"..";
    is_first.then(|| le_u32(block, 0))
}

/// Collects the names of the inodes that are of interest.
struct Collector<'a> {
    lost: &'a [Lost],
    /// Each name, with the age of its newest directory, or `None` if it was only in an
    /// unused part.
    names: TryMap<Name, Option<u32>>,
}

/// Returns the range of the files with one inode.
fn files_of(lost: &[Lost], inode: u32) -> core::ops::Range<usize> {
    let start = lost.partition_point(|lost| lost.key.number < inode);
    let count = lost[start..]
        .iter()
        .take_while(|lost| lost.key.number == inode)
        .count();
    start..start + count
}

impl Collector<'_> {
    /// Adds the names of one block. `order` is the age of the block, or `None` if it is a
    /// block of a directory that is still there.
    fn add_block(
        &mut self,
        ext: &Ext,
        block: &[u8],
        owner: &DirectoryBlock,
        order: Option<u32>,
    ) -> Result<()> {
        // An index looks like one empty entry, or is after the entry of the directory above.
        if owner.is_indexed && (owner.is_first || (le_u32(block, 0) == 0 && le_u16(block, 4) != 12))
        {
            return Ok(());
        }
        let (lost, names) = (self.lost, &mut self.names);
        for_each_entry(ext, block, &mut |entry| {
            let is_lost = !files_of(lost, entry.inode).is_empty();
            let is_removed_now = entry.is_removed && order.is_none();
            // The driver of ext2 clears the inode number of a removed name.
            let has_no_inode = entry.is_removed && entry.inode == 0;
            let is_of_interest = (entry.inode >= ext.first_inode || has_no_inode)
                && entry.name != b"."
                && entry.name != b".."
                && (has_no_inode || is_removed_now || (is_lost && order.is_some()));
            if !is_of_interest {
                return Ok(());
            }
            let age = order.filter(|_| !entry.is_removed);
            let name = Name {
                inode: entry.inode,
                directory: owner.directory,
                bytes: try_to_vec(entry.name)?,
            };
            match names.get_mut(&name) {
                Some(known) => *known = age.max(*known),
                None => {
                    names.insert(name, age)?;
                }
            }
            Ok(())
        })
    }
}

/// Finds the best name of each file, and the names that belong to none of them.
pub(super) fn find<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    journal: &mut Journal<'_>,
    lost: &[Lost],
    mut blocks: Vec<DirectoryBlock>,
    owners: &TryMap<u32, u32>,
) -> Result<Names> {
    sort_by_key(&mut blocks, |block| (block.block, block.directory));
    let mut collector = Collector {
        lost,
        names: TryMap::new(),
    };
    read_directories(ext, fs, journal, &blocks, &mut collector)?;
    let names = collector.names.into_sorted();
    // The names with an inode, to find the same name without one.
    let complete = names.partition_point(|(name, _)| name.inode == 0);
    let mut complete = try_collect(complete..names.len())?;
    let place = |index: usize| {
        let name: &Name = &names[index].0;
        (name.directory, name.bytes.as_slice())
    };
    sort_by(&mut complete, |left, right| {
        place(*left).cmp(&place(*right))
    });

    // The newest name of each file, and the names without one.
    let mut best = Vec::<Option<(Option<u32>, usize)>>::new();
    best.try_reserve_exact(lost.len())?;
    best.resize(lost.len(), None);
    let mut others = Vec::new();
    for (index, (name, order)) in names.iter().enumerate() {
        let files = files_of(lost, name.inode);
        if name.inode == 0 {
            let has_inode = complete
                .binary_search_by(|other| place(*other).cmp(&place(index)))
                .is_ok();
            if !has_inode && !is_name(ext, fs, name)? {
                try_push(&mut others, index)?;
            }
            continue;
        }
        let file = match order {
            Some(order) => {
                let is_of_owner = owners.get(&name.inode).is_some_and(|first| first <= order);
                if is_of_owner {
                    continue;
                }
                file_at(lost, files, *order)
            }
            // Only the state of the inode tells whose name this is.
            None if is_in_use(ext, fs, name.inode)? => {
                if is_name(ext, fs, name)? {
                    continue;
                }
                try_push(&mut others, index)?;
                continue;
            }
            None => files.last(),
        };
        if let Some(file) = file
            && best[file].is_none_or(|(known, _)| known < *order)
        {
            best[file] = Some((*order, index));
        }
    }

    let mut paths = Paths {
        ext,
        lost,
        names: &names,
        best: &best,
        known: TryMap::new(),
    };
    let mut found = Names {
        paths: Vec::new(),
        others: Vec::new(),
    };
    for file in &best {
        let path = match file {
            Some((_, name)) => paths.of_name(fs, &names[*name].0)?,
            None => (Vec::new(), true),
        };
        try_push(&mut found.paths, path)?;
    }
    for index in others {
        let name = &names[index].0;
        let path = paths.of_name(fs, name)?;
        try_push(&mut found.others, (name.inode, path))?;
    }
    Ok(found)
}

/// Returns the file that had an inode at one time: the newest one that began before it.
fn file_at(lost: &[Lost], files: core::ops::Range<usize>, order: u32) -> Option<usize> {
    let before = files
        .clone()
        .filter(|file| lost[*file].state.first <= order)
        .max_by_key(|file| lost[*file].state.first);
    before.or_else(|| files.min_by_key(|file| lost[*file].state.first))
}

fn is_in_use<T: Read + Seek>(ext: &Ext, fs: &mut T, inode: u32) -> Result<bool> {
    let inode = unless_damaged(ext.inode(fs, inode))?;
    Ok(inode.is_some_and(|inode| inode.is_in_use()))
}

/// Whether the directory still has the name. Linux copies entries when a directory grows.
fn is_name<T: Read + Seek>(ext: &Ext, fs: &mut T, name: &Name) -> Result<bool> {
    let Directory::Live(directory) = name.directory else {
        return Ok(false);
    };
    let found = ext.directory_at(directory).lookup(fs, &name.bytes);
    let found = unless_damaged(found)?;
    Ok(found.is_some_and(|found| name.inode == 0 || found.inode_number == name.inode))
}

/// Reads all blocks of directories, and then their copies in the journal.
fn read_directories<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    journal: &mut Journal<'_>,
    blocks: &[DirectoryBlock],
    collector: &mut Collector<'_>,
) -> Result<()> {
    let mut block = try_zeroed(ext.block_size as usize)?;
    for owner in blocks {
        let read = fs
            .seek(SeekFrom::Start(owner.block * u64::from(ext.block_size)))
            .and_then(|_| fs.read_exact(&mut block));
        if unless_damaged(read.map_err(Into::into))?.is_none() {
            continue;
        }
        let order = match owner.directory {
            Directory::Live(_) => None,
            Directory::Lost(index) => {
                // Another file can have the block now.
                let is_same = is_block_of(ext, collector.lost, owner, &block);
                if !is_same {
                    continue;
                }
                Some(collector.lost[index].state.last)
            }
        };
        collector.add_block(ext, &block, owner, order)?;
    }
    for index in 0..journal.copies().len() {
        let copy = journal.copies()[index];
        let start = blocks.partition_point(|owner| owner.block < copy.block);
        let owners = blocks[start..]
            .iter()
            .take_while(|owner| owner.block == copy.block);
        if !journal.read_copy(fs, copy, &mut block)? {
            continue;
        }
        let first = first_block_of(&block);
        if owners.clone().next().is_none() && first.is_none() {
            continue;
        }
        let owner = owner_at(ext, collector.lost, owners, &block, copy.order);
        let owner = match (owner, first) {
            (Some(owner), _) => *owner,
            // The inode of the directory is not known, but the block tells its number.
            (None, Some(inode)) => {
                let files = files_of(collector.lost, inode);
                let Some(file) = file_at(collector.lost, files, copy.order) else {
                    continue;
                };
                DirectoryBlock {
                    block: copy.block,
                    is_first: true,
                    directory: Directory::Lost(file),
                    is_indexed: false,
                }
            }
            (None, None) => continue,
        };
        collector.add_block(ext, &block, &owner, Some(copy.order))?;
    }
    Ok(())
}

/// Whether the bytes of a block are the ones of a directory that is not there any more.
fn is_block_of(ext: &Ext, lost: &[Lost], owner: &DirectoryBlock, block: &[u8]) -> bool {
    let Directory::Lost(index) = owner.directory else {
        return true;
    };
    let key = &lost[index].key;
    if owner.is_first {
        return first_block_of(block) == Some(key.number);
    }
    ext.checksum_seed.is_none_or(|seed| {
        verify_dir_block(seed, key.number, key.generation, block) != ChecksumState::Invalid
    })
}

/// Returns the directory that had a block at one time.
fn owner_at<'b>(
    ext: &Ext,
    lost: &[Lost],
    owners: impl Iterator<Item = &'b DirectoryBlock>,
    block: &[u8],
    order: u32,
) -> Option<&'b DirectoryBlock> {
    let first = first_block_of(block);
    let mut best = None::<(u32, &DirectoryBlock)>;
    for owner in owners {
        if owner.is_first != first.is_some() {
            continue;
        }
        let until = match owner.directory {
            Directory::Live(inode) => {
                if first.is_some_and(|first| first != inode) {
                    continue;
                }
                u32::MAX
            }
            Directory::Lost(index) => {
                if !is_block_of(ext, lost, owner, block) {
                    continue;
                }
                lost[index].state.last
            }
        };
        // The first one that went after this time.
        if until >= order && best.is_none_or(|(known, _)| until < known) {
            best = Some((until, owner));
        }
    }
    best.map(|(_, owner)| owner)
}

/// The paths of the directories.
struct Paths<'a> {
    ext: &'a Ext,
    lost: &'a [Lost],
    names: &'a [(Name, Option<u32>)],
    best: &'a [Option<(Option<u32>, usize)>],
    known: TryMap<Directory, Path>,
}

impl Paths<'_> {
    fn of_name<T: Read + Seek>(&mut self, fs: &mut T, name: &Name) -> Result<Path> {
        let (directory, is_orphan) = self.of_directory(fs, name.directory)?;
        Ok((join(&directory, &name.bytes)?, is_orphan))
    }

    fn of_directory<T: Read + Seek>(&mut self, fs: &mut T, directory: Directory) -> Result<Path> {
        // The directories without a known path, from the lowest one up.
        let mut unknown = Vec::new();
        let mut next = Some(directory);
        let (mut path, mut is_orphan) = loop {
            let Some(directory) = next else {
                break (Vec::new(), true);
            };
            if directory == Directory::Live(ROOT) {
                break (Vec::new(), false);
            }
            if let Some((path, is_orphan)) = self.known.get(&directory) {
                break (try_to_vec(path)?, *is_orphan);
            }
            // Damaged directories can hold each other.
            if unknown.len() == MAX_DEPTH {
                break (Vec::new(), true);
            }
            let found = self.name_and_parent(fs, directory)?;
            next = found.as_ref().map(|(_, parent)| *parent);
            try_push(&mut unknown, (directory, found.map(|(name, _)| name)))?;
        };
        while let Some((directory, name)) = unknown.pop() {
            match name {
                Some(name) => path = join(&path, &name)?,
                None => is_orphan = true,
            }
            self.known
                .insert(directory, (try_to_vec(&path)?, is_orphan))?;
        }
        Ok((path, is_orphan))
    }

    fn name_and_parent<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: Directory,
    ) -> Result<Option<(Vec<u8>, Directory)>> {
        match directory {
            Directory::Lost(index) => {
                debug_assert!(index < self.lost.len());
                let Some((_, name)) = self.best[index] else {
                    return Ok(None);
                };
                let name = &self.names[name].0;
                Ok(Some((try_to_vec(&name.bytes)?, name.directory)))
            }
            Directory::Live(inode) => {
                let Some(parent) = unless_damaged(parent_of(self.ext, fs, inode))?.flatten() else {
                    return Ok(None);
                };
                let name = unless_damaged(name_in(self.ext, fs, parent, inode))?.flatten();
                Ok(name.map(|name| (name, Directory::Live(parent))))
            }
        }
    }
}

/// Returns the inode of the directory above a directory.
fn parent_of<T: Read + Seek>(ext: &Ext, fs: &mut T, inode: u32) -> Result<Option<u32>> {
    let inode = ext.inode(fs, inode)?;
    if !inode.is_directory() || !inode.is_in_use() {
        return Ok(None);
    }
    if !inode.maps_blocks() {
        // A directory in its inode starts with the number of the one above it.
        return Ok(Some(le_u32(&inode.i_block(), 0)));
    }
    let mut start = [0; 24];
    inode.mapping().read_exact_at(ext, fs, 0, &mut start)?;
    Ok(first_block_of(&start).map(|_| le_u32(&start, 12)))
}

/// Returns the name that a directory has for an inode.
fn name_in<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    directory: u32,
    inode: u32,
) -> Result<Option<Vec<u8>>> {
    let mut entries = ext.directory_at(directory).raw_entries(fs)?;
    while let Some(entry) = entries.try_next(fs)? {
        if entry.inode_number() == inode {
            return if entry.is_encrypted_name() {
                Ok(Some(entry.name_nokey_encoded()?))
            } else {
                Ok(Some(try_to_vec(entry.name_bytes())?))
            };
        }
    }
    Ok(None)
}

fn join(directory: &[u8], name: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut path = Vec::new();
    path.try_reserve_exact(directory.len() + 1 + name.len())?;
    path.extend_from_slice(directory);
    if !directory.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    Ok(path)
}
