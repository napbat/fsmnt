//! The bytes of a B-tree node.

use alloc::vec::Vec;
use core::cmp::Ordering;

use fsmnt_parser_core::memory::{try_collect, try_zeroed};

use super::bytes::{put, put_header, seal};
use crate::btree::{
    BTN_DATA_OFFSET, BTOFF_INVALID, BTREE_INFO_SIZE, BtnodeFlags, BtreeFlags, BtreeInfo, BtreeNode,
};
use crate::error::{ApfsError, Result};
use crate::object::{OBJ_EPHEMERAL, OBJ_PHYSICAL, OBJ_VIRTUAL};

const BTREE: u32 = 2;
const BTREE_NODE: u32 = 3;
/// The size of a link to a child.
const LINK: usize = 8;
/// The entries that the table of contents grows by.
const TABLE_STEP: usize = 8;

/// A key with its value. Only a free queue has keys without a value.
pub(super) type Entry<'b> = (&'b [u8], Option<&'b [u8]>);

/// How the nodes of a tree store their entries.
#[derive(Clone, Copy, Debug)]
pub(super) struct Shape {
    flags: BtreeFlags,
    node_size: usize,
    key_size: usize,
    value_size: usize,
    subtype: u32,
}

impl Shape {
    pub(super) fn of(info: &BtreeInfo, subtype: u32, block_size: usize) -> Result<Self> {
        let malformed = |reason| ApfsError::Malformed {
            structure: "btree_info_t",
            reason,
        };
        if info.node_size as usize != block_size {
            return Err(ApfsError::Unsupported("B-tree nodes with several blocks"));
        }
        if info
            .flags
            .intersects(BtreeFlags::HASHED | BtreeFlags::NOHEADER)
        {
            return Err(malformed("a tree that can change has hashes or no headers"));
        }
        let (key_size, value_size) = (info.key_size as usize, info.val_size as usize);
        if key_size % 8 != 0 || value_size % 8 != 0 || key_size.max(value_size) > 64 {
            return Err(malformed("the size of a key or a value is unknown"));
        }
        Ok(Self {
            flags: info.flags,
            node_size: block_size,
            key_size,
            value_size,
            subtype,
        })
    }

    const fn is_fixed(&self, level: u16) -> bool {
        self.key_size != 0 && (level > 0 || self.value_size != 0)
    }

    const fn value_size(&self, level: u16) -> usize {
        if level > 0 { LINK } else { self.value_size }
    }

    fn padded(&self, length: usize) -> usize {
        if self.flags.contains(BtreeFlags::KV_NONALIGNED) {
            length
        } else {
            length.next_multiple_of(8)
        }
    }

    /// The bytes for the table of contents, the keys and the values.
    const fn room(&self, is_root: bool) -> usize {
        let end = if is_root { BTREE_INFO_SIZE } else { 0 };
        self.node_size - BTN_DATA_OFFSET - end
    }

    /// The smallest table for `count` entries.
    const fn table(&self, count: usize, level: u16) -> usize {
        let entry = if self.is_fixed(level) { 4 } else { 8 };
        count.next_multiple_of(TABLE_STEP) * entry
    }

    /// The bytes that entries need.
    fn size_of(&self, entries: &[Entry<'_>], level: u16) -> usize {
        let content: usize = entries
            .iter()
            .map(|(key, value)| {
                self.padded(key.len()) + value.map_or(0, |value| self.padded(value.len()))
            })
            .sum();
        self.table(entries.len(), level) + content
    }

    pub(super) fn fits(&self, entries: &[Entry<'_>], level: u16, is_root: bool) -> bool {
        self.size_of(entries, level) <= self.room(is_root)
    }

    /// Returns the number of entries for the first node, so that the rest needs as few
    /// nodes as possible. `at_end` tells that new entries come at the end, as in a file
    /// that grows. The nodes then get full.
    pub(super) fn split(&self, entries: &[Entry<'_>], level: u16, at_end: bool) -> Result<usize> {
        let fits = |part: &[Entry<'_>]| self.fits(part, level, false);
        let mut most = 1;
        while most < entries.len() && fits(&entries[..=most]) {
            most += 1;
        }
        if !fits(&entries[..most]) {
            return Err(ApfsError::Malformed {
                structure: "btree_node_phys_t",
                reason: "a record is larger than a node",
            });
        }
        if at_end || most == entries.len() {
            return Ok(most);
        }
        let half = self.size_of(entries, level) / 2;
        let mut count = 1;
        while count < most && self.size_of(&entries[..count], level) < half {
            count += 1;
        }
        Ok(if fits(&entries[count..]) { count } else { most })
    }

    pub(super) fn entry<'n>(&self, node: &'n BtreeNode, index: u32) -> Result<Entry<'n>> {
        let entry = node.entry(index, self.key_size, self.value_size(node.level()))?;
        Ok((entry.key, entry.value))
    }

    pub(super) fn entries<'n>(&self, node: &'n BtreeNode) -> Result<Vec<Entry<'n>>> {
        let mut entries = Vec::new();
        entries.try_reserve_exact(node.key_count() as usize + 1)?;
        for index in 0..node.key_count() {
            entries.push(self.entry(node, index)?);
        }
        Ok(entries)
    }

    /// The child at `index`.
    pub(super) fn link(&self, node: &BtreeNode, index: u32) -> Result<u64> {
        let (_, value) = self.entry(node, index)?;
        let link = value.and_then(|value| value.first_chunk());
        link.map(|link| u64::from_le_bytes(*link))
            .ok_or(ApfsError::Malformed {
                structure: "btree_node_phys_t",
                reason: "an entry has no link to a child",
            })
    }

    /// The index of the first entry that is not before `key`, and whether it is `key`.
    pub(super) fn search(
        &self,
        node: &BtreeNode,
        key: &[u8],
        compare: impl Fn(&[u8], &[u8]) -> Ordering,
    ) -> Result<(u32, bool)> {
        let (mut low, mut high) = (0, node.key_count());
        while low < high {
            let middle = low + (high - low) / 2;
            match compare(self.entry(node, middle)?.0, key) {
                Ordering::Less => low = middle + 1,
                Ordering::Equal => return Ok((middle, true)),
                Ordering::Greater => high = middle,
            }
        }
        Ok((low, false))
    }

    /// Makes the bytes of a node. `info` is there for a root. The entries must fit.
    pub(super) fn encode(
        &self,
        (oid, xid): (u64, u64),
        level: u16,
        entries: &[Entry<'_>],
        info: Option<&BtreeInfo>,
    ) -> Result<Vec<u8>> {
        let mut block = try_zeroed(self.node_size)?;
        let is_fixed = self.is_fixed(level);
        let room = self.room(info.is_some());
        let content = self.size_of(entries, level) - self.table(entries.len(), level);
        // A table with fixed sizes gets the space for all entries at once, as Apple
        // describes it. Another one gets some spare entries.
        let wanted = if is_fixed {
            self.table(room / (self.key_size + self.value_size(level) + 4), level)
        } else {
            self.table(entries.len().max(2 * TABLE_STEP), level)
        };
        let table = wanted
            .min((room - content) / 64 * 64)
            .max(self.table(entries.len(), level));

        let keys = BTN_DATA_OFFSET + table;
        let values = BTN_DATA_OFFSET + room;
        let (mut key_end, mut value_end) = (0, 0);
        for (index, (key, value)) in entries.iter().enumerate() {
            block[keys + key_end..][..key.len()].copy_from_slice(key);
            let value_offset = match value {
                Some(value) => {
                    value_end += self.padded(value.len());
                    block[values - value_end..][..value.len()].copy_from_slice(value);
                    short(value_end)?
                }
                None => BTOFF_INVALID,
            };
            let key_offset = short(key_end)?;
            if is_fixed {
                let place = BTN_DATA_OFFSET + index * 4;
                put(&mut block, place, key_offset.to_le_bytes());
                put(&mut block, place + 2, value_offset.to_le_bytes());
            } else {
                let place = BTN_DATA_OFFSET + index * 8;
                let value_length = short(value.map_or(0, <[u8]>::len))?;
                let words = [key_offset, short(key.len())?, value_offset, value_length];
                for (word, place) in words.into_iter().zip((place..).step_by(2)) {
                    put(&mut block, place, word.to_le_bytes());
                }
            }
            key_end += self.padded(key.len());
        }

        let mut flags = BtnodeFlags::empty();
        flags.set(BtnodeFlags::ROOT, info.is_some());
        flags.set(BtnodeFlags::LEAF, level == 0);
        flags.set(BtnodeFlags::FIXED_KV_SIZE, is_fixed);
        put(&mut block, 32, flags.bits().to_le_bytes());
        put(&mut block, 34, level.to_le_bytes());
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        put(&mut block, 36, count.to_le_bytes());
        let free = room - table - key_end - value_end;
        let areas = [
            (0, short(table)?),
            (short(key_end)?, short(free)?),
            (BTOFF_INVALID, 0),
            (BTOFF_INVALID, 0),
        ];
        for ((offset, length), place) in areas.into_iter().zip((40..).step_by(4)) {
            put(&mut block, place, offset.to_le_bytes());
            put(&mut block, place + 2, length.to_le_bytes());
        }
        if let Some(info) = info {
            self.put_info(&mut block, info);
        }
        let storage = if self.flags.contains(BtreeFlags::PHYSICAL) {
            OBJ_PHYSICAL
        } else if self.flags.contains(BtreeFlags::EPHEMERAL) {
            OBJ_EPHEMERAL
        } else {
            OBJ_VIRTUAL
        };
        let kind = if info.is_some() { BTREE } else { BTREE_NODE };
        put_header(&mut block, oid, xid, storage | kind, self.subtype);
        seal(&mut block);
        Ok(block)
    }

    fn put_info(&self, block: &mut [u8], info: &BtreeInfo) {
        let words = [
            self.flags.bits(),
            info.node_size,
            info.key_size,
            info.val_size,
            info.longest_key,
            info.longest_val,
        ];
        let start = self.node_size - BTREE_INFO_SIZE;
        for (word, place) in words.into_iter().zip((start..).step_by(4)) {
            put(block, place, word.to_le_bytes());
        }
        put(block, start + 24, info.key_count.to_le_bytes());
        put(block, start + 32, info.node_count.to_le_bytes());
    }
}

/// Converts an offset or a length in a node.
fn short(value: usize) -> Result<u16> {
    u16::try_from(value).map_err(|_| ApfsError::Unsupported("B-tree nodes of 64 KiB"))
}

/// Entries whose bytes the caller owns.
pub(super) fn borrowed(items: &[(Vec<u8>, Vec<u8>)]) -> Result<Vec<Entry<'_>>> {
    let entries = items
        .iter()
        .map(|(key, value)| (key.as_slice(), Some(value.as_slice())));
    Ok(try_collect(entries)?)
}
