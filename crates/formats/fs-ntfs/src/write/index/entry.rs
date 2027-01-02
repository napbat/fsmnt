//! The entries of an index node, as bytes.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::try_zeroed;

use crate::error::Result;
use crate::write::bytes::{offset16, put, short, u16_at, u64_at};

pub(super) const ENTRY_HEADER: usize = 16;
const HAS_CHILD: u16 = 1;
const IS_LAST: u16 = 2;
/// The offset of the name in the key of a directory entry.
pub(in crate::write) const NAME_OFFSET: usize = 66;

pub(super) fn entry_length(entries: &[u8], at: usize) -> usize {
    offset16(entries, at + 8).unwrap_or(0)
}

pub(super) fn entry_range(entries: &[u8], at: usize) -> Range<usize> {
    at..at + entry_length(entries, at)
}

pub(super) fn flags(entries: &[u8], at: usize) -> u16 {
    u16_at(entries, at + 12).unwrap_or(IS_LAST)
}

pub(super) fn is_last(entries: &[u8], at: usize) -> bool {
    flags(entries, at) & IS_LAST != 0
}

/// The key of an entry without its header.
pub(in crate::write) fn entry_key(entry: &[u8]) -> &[u8] {
    let length = offset16(entry, 10).unwrap_or(0);
    entry
        .get(ENTRY_HEADER..ENTRY_HEADER + length)
        .unwrap_or(&[])
}

/// The data of an entry that has no file reference.
pub(in crate::write) fn entry_data(entry: &[u8]) -> Option<&[u8]> {
    let start = offset16(entry, 0)?;
    entry.get(start..start + offset16(entry, 2)?)
}

pub(super) fn child(entries: &[u8], at: usize) -> Option<u64> {
    if flags(entries, at) & HAS_CHILD == 0 {
        return None;
    }
    u64_at(entries, entry_range(entries, at).end.checked_sub(8)?)
}

/// The offset of the last entry, which has no key.
pub(super) fn last_entry(entries: &[u8]) -> usize {
    let mut at = 0;
    while !is_last(entries, at) {
        at = entry_range(entries, at).end;
    }
    at
}

/// Copies an entry with another child.
pub(super) fn with_child(entry: &[u8], new: Option<u64>) -> Result<Vec<u8>> {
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

/// Changes the child of an entry that has one.
pub(super) fn set_child(entries: &mut [u8], at: usize, new: Option<u64>) {
    let end = entry_range(entries, at).end;
    if let (Some(new), true) = (new, child(entries, at).is_some()) {
        put(entries, end - 8, &new.to_le_bytes());
    }
}

pub(super) fn last_with(new: Option<u64>) -> Result<Vec<u8>> {
    let mut entry = [0; ENTRY_HEADER];
    put(&mut entry, 8, &short(ENTRY_HEADER).to_le_bytes());
    put(&mut entry, 12, &IS_LAST.to_le_bytes());
    with_child(&entry, new)
}

/// Makes an entry for a file name.
pub(in crate::write) fn name_entry(reference: u64, key: &[u8]) -> Result<Vec<u8>> {
    let mut entry = try_zeroed((ENTRY_HEADER + key.len()).next_multiple_of(8))?;
    let length = short(entry.len());
    put(&mut entry, 0, &reference.to_le_bytes());
    put(&mut entry, 8, &length.to_le_bytes());
    put(&mut entry, 10, &short(key.len()).to_le_bytes());
    put(&mut entry, ENTRY_HEADER, key);
    Ok(entry)
}

/// Makes an entry of a system file. `tail` is the padding after the data.
pub(in crate::write) fn data_entry(key: &[u8], data: &[u8], tail: &[u8]) -> Result<Vec<u8>> {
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
pub(in crate::write) fn key_name(key: &[u8]) -> &[u8] {
    let length = key.get(64).map_or(0, |length| 2 * usize::from(*length));
    key.get(NAME_OFFSET..NAME_OFFSET + length).unwrap_or(&[])
}

/// Checks that the entries fill a node and that only the last one has no key.
pub(super) fn check_entries(entries: &[u8], has_children: bool) -> bool {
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
pub(super) fn middle(entries: &[u8]) -> Option<usize> {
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

/// The number of entries with a key, up to two.
pub(super) fn root_count(entries: &[u8]) -> usize {
    if is_last(entries, 0) {
        return 0;
    }
    let second = entry_range(entries, 0).end;
    if is_last(entries, second) { 1 } else { 2 }
}

/// The offset of the entry before the one at `at`.
pub(super) fn before(entries: &[u8], at: usize) -> Option<usize> {
    let mut previous = None;
    let mut next = 0;
    while next < at {
        previous = Some(next);
        next = entry_range(entries, next).end;
    }
    previous
}
