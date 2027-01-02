//! The B-tree of an index: the names of a directory, or the keys of a system
//! file.
//!
//! The root node is an attribute in the file record. All other nodes are blocks
//! of the index allocation. An insertion splits a full node, and a removal joins
//! a node that is almost empty with its neighbor. So all leaves have the same
//! depth.

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::Range;

use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use super::attribute::{Attribute, Body, Mapped, kind};
use super::bytes::{append, long, narrow, offset16, offset32, put, short, splice, u16_at, u32_at, u64_at, wide};
use super::inode::Inode;
use super::runs::Runs;
use super::stage::Rank;
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::helpers::utf16le_units;
use crate::io::{Read, Seek};

/// The name of the index of a directory, in UTF-16LE.
pub(super) const FILE_NAMES: &[u8] = b"$\0I\x003\x000\0";

const ENTRY_HEADER: usize = 16;
const HAS_CHILD: u16 = 1;
const IS_LAST: u16 = 2;
const ROOT_HEADER: usize = 32;
const BLOCK_HEADER: usize = 24;
const MAX_DEPTH: usize = 32;
/// A name entry with its child needs at most 600 bytes, and a split must leave
/// one in each half.
const MIN_BLOCK: usize = 2048;
const MAX_BLOCK: usize = 64 * 1024;
const MAX_BITMAP: u64 = 1024 * 1024;
/// The offset of the name in the key of a directory entry.
pub(super) const NAME_OFFSET: usize = 66;

/// How an index sorts its keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Collation {
    FileName,
    /// The key is a list of numbers of 32 bits.
    Numbers,
}

/// An index that an operation changes. Its file is a part of it.
#[derive(Debug)]
pub(super) struct Index {
    pub(super) inode: Inode,
    /// The name of its attributes.
    name: &'static [u8],
    collation: Collation,
    block_size: usize,
    /// The bytes that the number of a block counts.
    block_unit: u64,
}

/// A node of the tree. The root has no number.
#[derive(Debug)]
struct Node {
    block: Option<u64>,
    entries: Vec<u8>,
    /// The bytes that the entries had on the volume.
    old_size: usize,
}

/// A node on the way to a key, and the offset of the entry there.
#[derive(Clone, Copy, Debug)]
struct Step {
    block: Option<u64>,
    at: usize,
}

/// The way to a key. The last step is the entry itself, or the place for it in
/// a leaf.
#[derive(Debug)]
struct Path {
    steps: Vec<Step>,
    is_found: bool,
}

fn entry_length(entries: &[u8], at: usize) -> usize {
    offset16(entries, at + 8).unwrap_or(0)
}

fn entry_range(entries: &[u8], at: usize) -> Range<usize> {
    at..at + entry_length(entries, at)
}

fn flags(entries: &[u8], at: usize) -> u16 {
    u16_at(entries, at + 12).unwrap_or(IS_LAST)
}

fn is_last(entries: &[u8], at: usize) -> bool {
    flags(entries, at) & IS_LAST != 0
}

/// The key of an entry without its header.
pub(super) fn entry_key(entry: &[u8]) -> &[u8] {
    let length = offset16(entry, 10).unwrap_or(0);
    entry.get(ENTRY_HEADER..ENTRY_HEADER + length).unwrap_or(&[])
}

/// The data of an entry that has no file reference.
pub(super) fn entry_data(entry: &[u8]) -> Option<&[u8]> {
    let start = offset16(entry, 0)?;
    entry.get(start..start + offset16(entry, 2)?)
}

fn child(entries: &[u8], at: usize) -> Option<u64> {
    if flags(entries, at) & HAS_CHILD == 0 {
        return None;
    }
    u64_at(entries, entry_range(entries, at).end.checked_sub(8)?)
}

/// The offset of the last entry, which has no key.
fn last_entry(entries: &[u8]) -> usize {
    let mut at = 0;
    while !is_last(entries, at) {
        at = entry_range(entries, at).end;
    }
    at
}

/// Copies an entry with another child.
fn with_child(entry: &[u8], new: Option<u64>) -> Result<Vec<u8>> {
    let old = if child(entry, 0).is_some() { 8 } else { 0 };
    let mut result = Vec::new();
    result.try_reserve_exact(entry.len() + 8)?;
    result.extend_from_slice(&entry[..entry.len() - old]);
    let mut flags = flags(entry, 0) & !HAS_CHILD;
    if let Some(new) = new {
        result.extend_from_slice(&new.to_le_bytes());
        flags |= HAS_CHILD;
    }
    let length = short(result.len());
    put(&mut result, 8, &length.to_le_bytes());
    put(&mut result, 12, &flags.to_le_bytes());
    Ok(result)
}

fn last_with(new: Option<u64>) -> Result<Vec<u8>> {
    let mut entry = [0; ENTRY_HEADER];
    put(&mut entry, 8, &short(ENTRY_HEADER).to_le_bytes());
    put(&mut entry, 12, &IS_LAST.to_le_bytes());
    with_child(&entry, new)
}

/// Makes an entry for a file name.
pub(super) fn name_entry(reference: u64, key: &[u8]) -> Result<Vec<u8>> {
    let mut entry = try_zeroed((ENTRY_HEADER + key.len()).next_multiple_of(8))?;
    let length = short(entry.len());
    put(&mut entry, 0, &reference.to_le_bytes());
    put(&mut entry, 8, &length.to_le_bytes());
    put(&mut entry, 10, &short(key.len()).to_le_bytes());
    put(&mut entry, ENTRY_HEADER, key);
    Ok(entry)
}

/// Makes an entry of a system file. `tail` is the padding after the data.
pub(super) fn data_entry(key: &[u8], data: &[u8], tail: &[u8]) -> Result<Vec<u8>> {
    let start = ENTRY_HEADER + key.len();
    let length = (start + data.len() + tail.len()).next_multiple_of(8);
    let mut entry = try_zeroed(length)?;
    put(&mut entry, 0, &short(start).to_le_bytes());
    put(&mut entry, 2, &short(data.len()).to_le_bytes());
    put(&mut entry, 8, &short(length).to_le_bytes());
    put(&mut entry, 10, &short(key.len()).to_le_bytes());
    put(&mut entry, ENTRY_HEADER, key);
    put(&mut entry, start, data);
    put(&mut entry, start + data.len(), tail);
    Ok(entry)
}

/// The name in the key of a directory entry, in UTF-16LE.
pub(super) fn key_name(key: &[u8]) -> &[u8] {
    let length = key.get(64).map_or(0, |length| 2 * usize::from(*length));
    key.get(NAME_OFFSET..NAME_OFFSET + length).unwrap_or(&[])
}

/// Checks that the entries fill a node and that only the last one has no key.
fn check_entries(entries: &[u8], has_children: bool) -> bool {
    let mut at = 0;
    loop {
        let length = entry_length(entries, at);
        let Some(entry) = entries.get(at..at + length) else {
            return false;
        };
        let (entry_flags, tail) = (flags(entries, at), if has_children { 8 } else { 0 });
        if length < ENTRY_HEADER + tail
            || !length.is_multiple_of(8)
            || (entry_flags & HAS_CHILD != 0) != has_children
        {
            return false;
        }
        at += length;
        if entry_flags & IS_LAST != 0 {
            return at == entries.len();
        }
        let key = offset16(entry, 10).unwrap_or(usize::MAX);
        if key > length - ENTRY_HEADER - tail {
            return false;
        }
    }
}

/// Returns the offset of the entry in the middle, with at least one entry on
/// each side of it.
fn middle(entries: &[u8]) -> Option<usize> {
    let last = last_entry(entries);
    let mut at = entry_range(entries, 0).end;
    let mut best = None;
    while at < last {
        let end = entry_range(entries, at).end;
        if end >= last && best.is_some() {
            break;
        }
        best = Some(at);
        if at >= last / 2 {
            break;
        }
        at = end;
    }
    best
}

impl Volume {
    /// The order of two names: first without the case, and then with it.
    pub(super) fn compare_names(&self, left: &[u8], right: &[u8]) -> Ordering {
        self.compare_names_without_case(left, right)
            .then_with(|| utf16le_units(left).cmp(utf16le_units(right)))
    }

    pub(super) fn compare_names_without_case(&self, left: &[u8], right: &[u8]) -> Ordering {
        let table = self.ntfs.upcase_table();
        let upper = |unit| table.u16_to_uppercase(unit);
        let (left, right) = (utf16le_units(left), utf16le_units(right));
        left.map(upper).cmp(right.map(upper))
    }

    /// Opens an index of `inode`.
    pub(super) fn open_index(&self, inode: Inode, name: &'static [u8]) -> Result<Index> {
        const FILE_NAME_ORDER: u32 = 1;
        const NUMBER: u32 = 0x10;
        const SECURITY_HASH: u32 = 0x12;
        const NUMBERS: u32 = 0x13;

        let root = inode.find(kind::INDEX_ROOT, name).and_then(Attribute::value);
        let root = root.ok_or_else(|| inode.damaged("it has no index"))?;
        let collation = match u32_at(root, 4) {
            Some(FILE_NAME_ORDER) => Collation::FileName,
            Some(NUMBER | SECURITY_HASH | NUMBERS) => Collation::Numbers,
            _ => return Err(inode.damaged("the order of its index is unknown")),
        };
        let block_size = offset32(root, 8)
            .filter(|size| (MIN_BLOCK..=MAX_BLOCK).contains(size) && size.is_power_of_two())
            .ok_or_else(|| inode.damaged("its index blocks have an invalid size"))?;
        let block_unit = if self.cluster_size <= wide(block_size) {
            self.cluster_size
        } else {
            512
        };
        Ok(Index {
            inode,
            name,
            collation,
            block_size,
            block_unit,
        })
    }

    /// The value of an index root without entries, for blocks of `size` bytes.
    pub(super) fn empty_index(&self, size: usize) -> Result<Vec<u8>> {
        let blocks = if self.cluster_size <= wide(size) {
            wide(size) / self.cluster_size
        } else {
            wide(size) / 512
        };
        let mut root = try_zeroed(ROOT_HEADER)?;
        put(&mut root, 0, &kind::FILE_NAME.to_le_bytes());
        put(&mut root, 4, &1_u32.to_le_bytes());
        put(&mut root, 8, &long(size).to_le_bytes());
        root[12] = u8::try_from(blocks).map_err(|_| NtfsError::FileTooLarge)?;
        set_root_entries(&mut root, &last_with(None)?)?;
        Ok(root)
    }

    fn compare_keys(&self, collation: Collation, left: &[u8], right: &[u8]) -> Ordering {
        match collation {
            Collation::FileName => self.compare_names(key_name(left), key_name(right)),
            Collation::Numbers => numbers(left).cmp(numbers(right)),
        }
    }
}

fn numbers(key: &[u8]) -> impl Iterator<Item = u32> + '_ {
    let (numbers, _) = key.as_chunks::<4>();
    numbers.iter().map(|number| u32::from_le_bytes(*number))
}

fn set_root_entries(root: &mut Vec<u8>, entries: &[u8]) -> Result<()> {
    root.truncate(ROOT_HEADER);
    append(root, entries)?;
    let size = long(16 + entries.len());
    put(root, 16, &16_u32.to_le_bytes());
    put(root, 20, &size.to_le_bytes());
    put(root, 24, &size.to_le_bytes());
    let has_children = u32::from(child(entries, 0).is_some());
    put(root, 28, &has_children.to_le_bytes());
    Ok(())
}

impl Index {
    fn damaged(&self) -> NtfsError {
        self.inode.damaged("its index is invalid")
    }

    fn allocation(&self) -> Result<&Runs> {
        let allocation = self.inode.find(kind::INDEX_ALLOCATION, self.name);
        match allocation.map(|attribute| &attribute.body) {
            Some(Body::Mapped(mapped)) => Ok(&mapped.runs),
            _ => Err(self.damaged()),
        }
    }

    /// The offset of the entries in a block.
    fn block_start(&self) -> usize {
        (BLOCK_HEADER + 16 + 2 * (1 + self.block_size / 512)).next_multiple_of(8)
    }

    fn capacity(&self) -> usize {
        self.block_size - self.block_start()
    }

    fn load<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        block: Option<u64>,
    ) -> Result<Node> {
        let bytes;
        let node = match block {
            None => {
                let root = self.inode.find(kind::INDEX_ROOT, self.name);
                let root = root.and_then(Attribute::value).ok_or_else(|| self.damaged())?;
                root.get(16..)
            }
            Some(number) => {
                let offset = number.checked_mul(self.block_unit);
                let offset = offset.ok_or_else(|| self.damaged())?;
                let runs = self.allocation()?;
                bytes = volume.read_block(fs, runs, offset, self.block_size, Some(b"INDX"))?;
                if u64_at(&bytes, 16) != Some(number) {
                    return Err(self.damaged());
                }
                bytes.get(BLOCK_HEADER..)
            }
        };
        let entries = node.and_then(|node| {
            let (start, end) = (offset32(node, 0)?, offset32(node, 4)?);
            let has_children = node.get(12)? & 1 != 0;
            let entries = node.get(start..end)?;
            check_entries(entries, has_children).then_some(entries)
        });
        let entries = try_to_vec(entries.ok_or_else(|| self.damaged())?)?;
        Ok(Node {
            block,
            old_size: entries.len(),
            entries,
        })
    }

    fn store(&mut self, volume: &mut Volume, node: &Node) -> Result<()> {
        let Some(number) = node.block else {
            let Some(root) = self.inode.value_mut(kind::INDEX_ROOT, self.name) else {
                return Err(self.damaged());
            };
            return set_root_entries(root, &node.entries);
        };
        let start = self.block_start();
        let mut block = try_zeroed(self.block_size)?;
        put(&mut block, 0, b"INDX");
        put(&mut block, 4, &short(BLOCK_HEADER + 16).to_le_bytes());
        put(&mut block, 6, &short(1 + self.block_size / 512).to_le_bytes());
        put(&mut block, 16, &number.to_le_bytes());
        put(&mut block, 24, &long(start - BLOCK_HEADER).to_le_bytes());
        let end = start + node.entries.len();
        put(&mut block, 28, &long(end - BLOCK_HEADER).to_le_bytes());
        put(&mut block, 32, &long(self.block_size - BLOCK_HEADER).to_le_bytes());
        block[36] = u8::from(child(&node.entries, 0).is_some());
        put(&mut block, start, &node.entries);
        let rank = match node.old_size {
            0 => Rank::New,
            old if old < node.entries.len() => Rank::Grown,
            _ => Rank::Shrunk,
        };
        volume.put_block(self.allocation()?, number * self.block_unit, block, true, rank)
    }

    /// Searches for a key. `compare` tells how it compares with each key.
    fn search<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        compare: impl Fn(&[u8]) -> Ordering,
    ) -> Result<(Path, Node)> {
        let mut path = Path {
            steps: Vec::new(),
            is_found: false,
        };
        let mut node = self.load(volume, fs, None)?;
        loop {
            let mut at = 0;
            let entries = &node.entries;
            while !is_last(entries, at) {
                let range = entry_range(entries, at);
                match compare(entry_key(&entries[range.clone()])) {
                    Ordering::Greater => at = range.end,
                    Ordering::Equal => {
                        path.is_found = true;
                        break;
                    }
                    Ordering::Less => break,
                }
            }
            let step = Step {
                block: node.block,
                at,
            };
            try_push(&mut path.steps, step)?;
            match child(&node.entries, at).filter(|_| !path.is_found) {
                None => return Ok((path, node)),
                Some(_) if path.steps.len() == MAX_DEPTH => return Err(self.damaged()),
                Some(next) => node = self.load(volume, fs, Some(next))?,
            }
        }
    }

    fn search_key<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        key: &[u8],
    ) -> Result<(Path, Node)> {
        self.search(volume, fs, |other| volume.compare_keys(self.collation, key, other))
    }

    /// Returns the first entry for which `compare` finds the same key.
    pub(super) fn find<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        compare: impl Fn(&[u8]) -> Ordering,
    ) -> Result<Option<Vec<u8>>> {
        let (path, node) = self.search(volume, fs, compare)?;
        let Some(step) = path.steps.last().filter(|_| path.is_found) else {
            return Ok(None);
        };
        let entry = &node.entries[entry_range(&node.entries, step.at)];
        Ok(Some(with_child(entry, None)?))
    }

    pub(super) fn get<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.find(volume, fs, |other| volume.compare_keys(self.collation, key, other))
    }

    /// Returns the first entry whose key is not smaller than `key`.
    pub(super) fn at_least<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let (path, _) = self.search_key(volume, fs, key)?;
        for step in path.steps.iter().rev() {
            let node = self.load(volume, fs, step.block)?;
            if !is_last(&node.entries, step.at) {
                let entry = &node.entries[entry_range(&node.entries, step.at)];
                return Ok(Some(with_child(entry, None)?));
            }
        }
        Ok(None)
    }

    /// Whether `wanted` is true for an entry. The search ends after `limit`
    /// nodes.
    pub(super) fn any<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
        limit: usize,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> Result<bool> {
        let mut blocks = Vec::new();
        try_push(&mut blocks, None)?;
        for _ in 0..limit {
            let Some(block) = blocks.pop() else {
                break;
            };
            let node = self.load(volume, fs, block)?;
            let mut at = 0;
            loop {
                if let Some(next) = child(&node.entries, at) {
                    try_push(&mut blocks, Some(next))?;
                }
                if is_last(&node.entries, at) {
                    break;
                }
                let range = entry_range(&node.entries, at);
                at = range.end;
                if wanted(&node.entries[range]) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Returns the entry with the largest key.
    pub(super) fn last<T: Read + Seek>(
        &self,
        volume: &Volume,
        fs: &mut T,
    ) -> Result<Option<Vec<u8>>> {
        let mut node = self.load(volume, fs, None)?;
        for _ in 0..MAX_DEPTH {
            let last = last_entry(&node.entries);
            if let Some(next) = child(&node.entries, last) {
                node = self.load(volume, fs, Some(next))?;
                continue;
            }
            return match before(&node.entries, last) {
                Some(at) => Ok(Some(try_to_vec(
                    &node.entries[entry_range(&node.entries, at)],
                )?)),
                None => Ok(None),
            };
        }
        Err(self.damaged())
    }

    /// Whether the index has no key.
    pub(super) fn is_empty<T: Read + Seek>(&self, volume: &Volume, fs: &mut T) -> Result<bool> {
        let root = self.load(volume, fs, None)?;
        Ok(is_last(&root.entries, 0) && self.last(volume, fs)?.is_none())
    }

    /// Changes an entry without a change of its size or of its order. Returns
    /// whether the entry is in the root, so that the caller must store the file.
    pub(super) fn update<T: Read + Seek>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        key: &[u8],
        change: impl FnOnce(&mut [u8]),
    ) -> Result<bool> {
        let (path, mut node) = self.search_key(volume, fs, key)?;
        let step = path.steps.last().filter(|_| path.is_found);
        let step = step.ok_or_else(|| self.damaged())?;
        let range = entry_range(&node.entries, step.at);
        change(&mut node.entries[range]);
        self.store(volume, &node)?;
        Ok(node.block.is_none())
    }

    /// Adds an entry, which has no child.
    pub(super) fn insert<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        entry: &[u8],
    ) -> Result<()> {
        let (mut path, mut node) = self.search_key(volume, fs, entry_key(entry))?;
        if path.is_found {
            return Err(NtfsError::AlreadyExists);
        }
        let at = path.steps.pop().map_or(0, |step| step.at);
        splice(&mut node.entries, at..at, entry)?;
        self.settle(volume, fs, path.steps, node)
    }

    /// Stores a node, and splits it and the nodes above it if they are full.
    fn settle<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        mut steps: Vec<Step>,
        mut node: Node,
    ) -> Result<()> {
        loop {
            if node.block.is_none() {
                return self.settle_root(volume, fs, node);
            }
            if node.entries.len() <= self.capacity() {
                return self.store(volume, &node);
            }
            let step = steps.pop().ok_or_else(|| self.damaged())?;
            let mut parent = self.load(volume, fs, step.block)?;
            let right = self.new_node(volume, fs)?;
            self.split(volume, node, right, (&mut parent, step.at..step.at))?;
            node = parent;
        }
    }

    /// Divides the entries of `left` between it and the empty node `right`. The
    /// entry in the middle goes to the parent, in the place of `range`. The
    /// entry after that gets the child `right`.
    fn split(
        &mut self,
        volume: &mut Volume,
        mut left: Node,
        mut right: Node,
        (parent, range): (&mut Node, Range<usize>),
    ) -> Result<()> {
        let at = middle(&left.entries).ok_or_else(|| self.damaged())?;
        let entry = entry_range(&left.entries, at);
        right.entries = try_to_vec(&left.entries[entry.end..])?;
        let middle = with_child(&left.entries[entry], left.block)?;
        let last = last_with(child(&left.entries, at))?;
        splice(&mut left.entries, at.., &last)?;
        if left.entries.len().max(right.entries.len()) > self.capacity() {
            return Err(self.damaged());
        }

        let next = parent.entries.get(range.end..).filter(|rest| !rest.is_empty());
        let next = next.ok_or_else(|| self.damaged())?;
        let next = with_child(&next[entry_range(next, 0)], right.block)?;
        let next_range = entry_range(&parent.entries, range.end);
        parent.entries[next_range].copy_from_slice(&next);
        splice(&mut parent.entries, range, &middle)?;
        self.store(volume, &right)?;
        self.store(volume, &left)
    }

    /// Stores the root. If it is too large for the file record, its entries go to
    /// a new node below it.
    fn settle_root<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        mut root: Node,
    ) -> Result<()> {
        loop {
            self.store(volume, &root)?;
            if volume.fits(&self.inode) {
                return Ok(());
            }
            let has_children = child(&root.entries, 0).is_some();
            let count = root_count(&root.entries);
            if count == 0 || count == 1 && has_children {
                // The other attributes must leave the record.
                return Ok(());
            }
            let mut below = self.new_node(volume, fs)?;
            below.entries = core::mem::replace(&mut root.entries, last_with(below.block)?);
            if below.entries.len() > self.capacity() {
                return Err(self.damaged());
            }
            self.store(volume, &below)?;
        }
    }

    /// Removes a key.
    pub(super) fn remove<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        key: &[u8],
    ) -> Result<()> {
        let (mut path, node) = self.search_key(volume, fs, key)?;
        let step = path.steps.pop().filter(|_| path.is_found);
        let step = step.ok_or_else(|| self.damaged())?;
        let Some(below) = child(&node.entries, step.at) else {
            return self.remove_from_leaf(volume, fs, path.steps, node, step.at);
        };

        // The last key before this one is in a leaf. It takes the place.
        let mut leaf = self.load(volume, fs, Some(below))?;
        for _ in 0..MAX_DEPTH {
            match child(&leaf.entries, last_entry(&leaf.entries)) {
                Some(next) => leaf = self.load(volume, fs, Some(next))?,
                None => break,
            }
        }
        let last = before(&leaf.entries, last_entry(&leaf.entries));
        let last = last.ok_or_else(|| self.damaged())?;
        let other = try_to_vec(&leaf.entries[entry_range(&leaf.entries, last)])?;
        if child(&other, 0).is_some() {
            return Err(self.damaged());
        }
        let (mut path, leaf) = self.search_key(volume, fs, entry_key(&other))?;
        let step = path.steps.pop().filter(|_| path.is_found);
        let step = step.ok_or_else(|| self.damaged())?;
        self.remove_from_leaf(volume, fs, path.steps, leaf, step.at)?;

        // The nodes can have changed.
        let (mut path, mut node) = self.search_key(volume, fs, key)?;
        let step = path.steps.pop().filter(|_| path.is_found);
        let step = step.ok_or_else(|| self.damaged())?;
        let range = entry_range(&node.entries, step.at);
        let entry = with_child(&other, child(&node.entries, step.at))?;
        splice(&mut node.entries, range, &entry)?;
        self.settle(volume, fs, path.steps, node)
    }

    fn remove_from_leaf<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        mut steps: Vec<Step>,
        mut node: Node,
        at: usize,
    ) -> Result<()> {
        let range = entry_range(&node.entries, at);
        node.entries.drain(range);
        // A node that is almost empty joins its neighbor.
        while node.block.is_some() && node.entries.len() < self.capacity() / 3 {
            let step = steps.pop().ok_or_else(|| self.damaged())?;
            let mut parent = self.load(volume, fs, step.block)?;
            let (left_at, right_at) = match before(&parent.entries, step.at) {
                Some(left) => (left, step.at),
                None if is_last(&parent.entries, step.at) => break,
                None => (step.at, entry_range(&parent.entries, step.at).end),
            };
            let is_left = left_at == step.at;
            let sibling = child(&parent.entries, if is_left { right_at } else { left_at });
            let sibling = self.load(volume, fs, Some(sibling.ok_or_else(|| self.damaged())?))?;
            let is_empty = is_last(&node.entries, 0);
            let (mut left, right) = if is_left { (node, sibling) } else { (sibling, node) };

            let end = last_entry(&left.entries);
            let separator = &parent.entries[left_at..right_at];
            let separator = with_child(separator, child(&left.entries, end))?;
            let joined = end + separator.len() + right.entries.len();
            if joined > self.capacity() && !is_empty {
                let node = if is_left { left } else { right };
                return self.store(volume, &node);
            }
            splice(&mut left.entries, end.., &separator)?;
            append(&mut left.entries, &right.entries)?;
            if joined > self.capacity() {
                // The neighbor gives some of its entries.
                self.split(volume, left, right, (&mut parent, left_at..right_at))?;
                return self.settle(volume, fs, steps, parent);
            }
            self.store(volume, &left)?;
            self.free_block(volume, fs, right.block)?;
            let next = entry_range(&parent.entries, right_at);
            let entry = with_child(&parent.entries[next.clone()], left.block)?;
            splice(&mut parent.entries, next, &entry)?;
            parent.entries.drain(left_at..right_at);
            node = parent;
        }
        self.store(volume, &node)?;
        let root = self.load(volume, fs, None)?;
        self.collapse_root(volume, fs, root)
    }

    /// Moves the entries of the only node below the root into the root.
    fn collapse_root<T: Disk>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        mut root: Node,
    ) -> Result<()> {
        while is_last(&root.entries, 0) {
            let Some(below) = child(&root.entries, 0) else {
                break;
            };
            let node = self.load(volume, fs, Some(below))?;
            // A root that becomes full again at once would need a new node.
            if node.entries.len() > volume.record_size / 4 {
                return Ok(());
            }
            let old = core::mem::replace(&mut root.entries, node.entries);
            self.store(volume, &root)?;
            if !volume.fits(&self.inode) && !is_last(&root.entries, 0) {
                root.entries = old;
                return self.store(volume, &root);
            }
            self.free_block(volume, fs, Some(below))?;
        }
        if child(&root.entries, 0).is_none() {
            for kind in [kind::INDEX_ALLOCATION, kind::BITMAP] {
                let attribute = self.inode.remove(kind, self.name);
                if let Some(Body::Mapped(mapped)) = attribute.map(|attribute| attribute.body) {
                    volume.release(&mapped.runs)?;
                }
            }
        }
        Ok(())
    }

    /// Changes a bit in the bitmap of the blocks.
    fn set_block<T: Read + Seek>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        index: u64,
        is_used: bool,
    ) -> Result<()> {
        const PART: usize = 512;

        let name = self.name;
        let (byte, mask) = (index / 8, 1_u8 << (index % 8));
        let change = |byte: &mut u8| {
            if is_used {
                *byte |= mask;
            } else {
                *byte &= !mask;
            }
        };
        let damaged = self.damaged();
        let Some(bitmap) = self.inode.find_mut(kind::BITMAP, name) else {
            return Err(damaged);
        };
        match &mut bitmap.body {
            Body::Resident(value) => {
                change(value.get_mut(narrow(byte)?).ok_or(damaged)?);
                Ok(())
            }
            Body::Mapped(mapped) => {
                let start = byte / wide(PART) * wide(PART);
                let mut block = volume.read_block(fs, &mapped.runs, start, PART, None)?;
                change(&mut block[narrow(byte - start)?]);
                let rank = if is_used { Rank::Grown } else { Rank::Shrunk };
                volume.put_block(&mapped.runs, start, block, false, rank)
            }
        }
    }

    fn free_block<T: Read + Seek>(
        &mut self,
        volume: &mut Volume,
        fs: &mut T,
        block: Option<u64>,
    ) -> Result<()> {
        let offset = block.ok_or_else(|| self.damaged())? * self.block_unit;
        volume.drop_block(self.allocation()?, offset);
        self.set_block(volume, fs, offset / wide(self.block_size), false)
    }

    /// Takes a block of the allocation for a new node, and makes the allocation
    /// longer if it has no free one.
    fn new_node<T: Disk>(&mut self, volume: &mut Volume, fs: &mut T) -> Result<Node> {
        if self.inode.find(kind::INDEX_ALLOCATION, self.name).is_none() {
            let name = || try_to_vec(self.name);
            let allocation = Attribute {
                kind: kind::INDEX_ALLOCATION,
                name: name()?,
                flags: 0,
                indexed: 0,
                body: Body::Mapped(Mapped {
                    runs: Runs::default(),
                    size: 0,
                    initialized: 0,
                    unit: 0,
                }),
            };
            let bitmap = Attribute::resident(kind::BITMAP, name()?, try_zeroed(8)?);
            volume.add_attribute(&mut self.inode, allocation)?;
            volume.add_attribute(&mut self.inode, bitmap)?;
        }
        let block_size = wide(self.block_size);
        let bitmap = self.load_bitmap(volume, fs)?;
        let free = bitmap.iter().position(|byte| *byte != 0xFF);
        let free = free.map_or(8 * wide(bitmap.len()), |at| {
            8 * wide(at) + u64::from(bitmap[at].trailing_ones())
        });
        if free >= 8 * wide(bitmap.len()) {
            self.grow_bitmap(volume, fs)?;
        }

        let damaged = self.damaged();
        let allocation = self.inode.find_mut(kind::INDEX_ALLOCATION, self.name);
        let Some(Body::Mapped(mapped)) = allocation.map(|attribute| &mut attribute.body) else {
            return Err(damaged);
        };
        let end = (free + 1) * block_size;
        let missing = end
            .div_ceil(volume.cluster_size)
            .saturating_sub(mapped.runs.length());
        volume.allocate(fs, &mut mapped.runs, missing)?;
        mapped.size = mapped.size.max(end);
        mapped.initialized = mapped.initialized.max(end);
        self.set_block(volume, fs, free, true)?;
        Ok(Node {
            block: Some(free * block_size / self.block_unit),
            entries: Vec::new(),
            old_size: 0,
        })
    }

    /// Reads the bitmap of the blocks, with the changes of this operation.
    fn load_bitmap<T: Read + Seek>(&self, volume: &Volume, fs: &mut T) -> Result<Vec<u8>> {
        const PART: usize = 512;

        let bitmap = self.inode.find(kind::BITMAP, self.name);
        let bitmap = bitmap.ok_or_else(|| self.damaged())?;
        if bitmap.size() > MAX_BITMAP {
            return Err(NtfsError::FileTooLarge);
        }
        match &bitmap.body {
            Body::Resident(value) => Ok(try_to_vec(value)?),
            Body::Mapped(mapped) => {
                let mut value = Vec::new();
                while wide(value.len()) < mapped.size {
                    let offset = wide(value.len());
                    let part = volume.read_block(fs, &mapped.runs, offset, PART, None)?;
                    append(&mut value, &part)?;
                }
                value.truncate(narrow(mapped.size)?);
                Ok(value)
            }
        }
    }

    /// Adds eight bytes without blocks to the bitmap.
    fn grow_bitmap<T: Disk>(&mut self, volume: &mut Volume, fs: &mut T) -> Result<()> {
        let damaged = self.damaged();
        let Some(bitmap) = self.inode.find_mut(kind::BITMAP, self.name) else {
            return Err(damaged);
        };
        match &mut bitmap.body {
            Body::Resident(value) => append(value, &[0; 8]),
            Body::Mapped(mapped) => {
                let size = mapped.size + 8;
                if size > mapped.runs.length() * volume.cluster_size {
                    let start = mapped.runs.length() * volume.cluster_size;
                    volume.allocate(fs, &mut mapped.runs, 1)?;
                    // Nothing uses this cluster yet.
                    mapped
                        .runs
                        .clear(fs, volume.cluster_size, start, volume.cluster_size)?;
                }
                mapped.size = size;
                mapped.initialized = size;
                Ok(())
            }
        }
    }
}

/// The number of entries with a key, up to two.
fn root_count(entries: &[u8]) -> usize {
    if is_last(entries, 0) {
        return 0;
    }
    let second = entry_range(entries, 0).end;
    if is_last(entries, second) { 1 } else { 2 }
}

/// The offset of the entry before the one at `at`.
fn before(entries: &[u8], at: usize) -> Option<usize> {
    let mut previous = None;
    let mut next = 0;
    while next < at {
        previous = Some(next);
        next = entry_range(entries, next).end;
    }
    previous
}
