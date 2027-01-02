//! Moves the data and the entries of a file out of its inode.

use core::ops::Range;

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{try_to_vec, try_zeroed};

use super::change::Change;
use super::inode::{set_empty_map, set_size};
use crate::error::{ExtError, Result};
use crate::inode::InodeFlags;
use crate::io::{Read, Seek};
use crate::orphan::htree_mutate::{LeafEntry, collect_leaf_entries, directory_block};
use crate::orphan::mapping::block_limit;
use crate::xattr::inline::find_system_data_range;

const ENTRY_HEADER: usize = 16;

/// Where the attributes in the inode start.
pub(super) fn attributes(bytes: &[u8]) -> usize {
    let extra = if bytes.len() > 130 {
        usize::from(le_u16(bytes, 0x80))
    } else {
        0
    };
    (128 + extra).min(bytes.len())
}

/// The parts of an inode that hold the entries of an inline directory. The
/// first four bytes of the block map hold the parent.
pub(super) fn entry_regions(bytes: &[u8], inode: u32) -> Result<[Range<usize>; 2]> {
    let start = attributes(bytes);
    let overflow = find_system_data_range(&bytes[start..], inode)?
        .map_or(0..0, |(offset, length)| {
            start + offset..start + offset + length
        });
    Ok([0x2C..0x64, overflow])
}

/// Removes the attribute that has the rest of the inline data
/// (`ext4_xattr_set_entry`). The other attributes stay.
fn remove_inline_attribute(bytes: &mut [u8], inode: u32) -> Result<()> {
    let damaged = || ExtError::InvalidInlineData { inode };
    let start = attributes(bytes);
    let ibody = &mut bytes[start..];
    let Some((value, length)) = find_system_data_range(ibody, inode)? else {
        return Ok(());
    };
    // Values are aligned, and their offsets count from the first entry.
    let value = value - 4;
    let length = length.next_multiple_of(4);
    let entries = &mut ibody[4..];
    let mut found = None;
    let mut lowest = entries.len();
    let mut offset = 0;
    while offset + 4 <= entries.len() && le_u32(entries, offset) != 0 {
        if offset + ENTRY_HEADER > entries.len() {
            return Err(damaged());
        }
        let size = (ENTRY_HEADER + usize::from(entries[offset])).next_multiple_of(4);
        if offset + size > entries.len() {
            return Err(damaged());
        }
        if entries[offset + 1] == 7 && &entries[offset + ENTRY_HEADER..][..4] == b"data" {
            found = Some((offset, size));
        }
        if le_u32(entries, offset + 8) != 0 && le_u32(entries, offset + 4) == 0 {
            lowest = lowest.min(le_u16(entries, offset + 2).into());
        }
        offset += size;
    }
    let (entry, size) = found.ok_or_else(damaged)?;
    if length > 0 && (lowest < offset || lowest > value || value + length > entries.len()) {
        return Err(damaged());
    }
    if length > 0 {
        entries.copy_within(lowest..value, lowest + length);
        entries[lowest..lowest + length].fill(0);
        let mut other = 0;
        while other < offset {
            let place = usize::from(le_u16(entries, other + 2));
            if le_u32(entries, other + 8) != 0 && le_u32(entries, other + 4) == 0 && place < value {
                let place = u16::try_from(place + length).map_err(|_| damaged())?;
                entries[other + 2..other + 4].copy_from_slice(&place.to_le_bytes());
            }
            other += (ENTRY_HEADER + usize::from(entries[other])).next_multiple_of(4);
        }
    }
    entries.copy_within(entry + size..offset, entry);
    entries[offset - size..offset].fill(0);
    if offset == size {
        // No attribute is left.
        ibody[..4].fill(0);
    }
    Ok(())
}

impl Change<'_> {
    /// Moves the data of a file to a block if it is in the inode.
    pub(super) fn unpack_file<T: Read + Seek>(&mut self, fs: &mut T, number: u32) -> Result<()> {
        let inode = self.inode(fs, number)?;
        if !inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
            return Ok(());
        }
        let size = usize::try_from(inode.size()).map_err(|_| ExtError::FileTooLarge)?;
        if size > self.ext.block_size() as usize {
            return Err(ExtError::InvalidInlineData { inode: number });
        }
        let mut data = try_zeroed(size)?;
        let file = inode.open_file()?.into_positioned();
        file.read_at(self.ext, fs, 0, &mut data)?;
        self.leave_inode(fs, number)?;
        if size > 0 {
            let physical =
                self.count_blocks(fs, number, |change, fs| change.add_first_block(fs, number))?;
            self.put_data(physical, &data)?;
        }
        Ok(())
    }

    /// Moves the entries of a directory from the inode to a block. The caller
    /// counts the block.
    pub(super) fn unpack_directory<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
    ) -> Result<()> {
        let bytes = self.mutator.current_inode_bytes(fs, number)?;
        let has_filetype = self.ext.has_filetype();
        let directory = |inode, name: &[u8]| -> Result<LeafEntry> {
            Ok(LeafEntry {
                inode,
                file_type: if has_filetype { 2 } else { 0 },
                name: try_to_vec(name)?,
                order: 0,
                hash: 0,
            })
        };
        let mut entries = Vec::from([
            directory(number, b".")?,
            directory(le_u32(&bytes, 0x28), b"..")?,
        ]);
        for region in entry_regions(&bytes, number)? {
            let more = collect_leaf_entries(&bytes[region], has_filetype, number)?;
            entries.try_reserve(more.len())?;
            entries.extend(more);
        }
        let generation = le_u32(&bytes, 0x64);
        let block = directory_block(self.ext, number, generation, &entries)?;
        self.leave_inode(fs, number)?;
        let physical = self.add_first_block(fs, number)?;
        self.mutator.put_directory_block(physical, number, block)?;
        let size = u64::from(self.ext.block_size());
        self.edit_inode(fs, number, |bytes| set_size(bytes, size))
    }

    fn leave_inode<T: Read + Seek>(&mut self, fs: &mut T, number: u32) -> Result<()> {
        let ext = self.ext;
        Ok(self.mutator.patch_inode_scratch(fs, number, |bytes| {
            remove_inline_attribute(bytes, number)?;
            set_empty_map(ext, bytes);
            Ok(())
        })?)
    }

    /// Gives a file without blocks its first one. The caller fills it and counts
    /// it.
    pub(super) fn add_first_block<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
    ) -> Result<u64> {
        let limit = block_limit(self.inode(fs, number)?.flags());
        let goal = self.first_goal(number);
        let (physical, _) = self.mutator.allocate_run(fs, goal, 1, limit)?;
        self.map_run(fs, number, (0, physical, 1))?;
        Ok(physical)
    }
}

#[cfg(test)]
mod tests {
    use super::{attributes, remove_inline_attribute};
    use crate::xattr::{Xattr, parse_ibody_entries};

    /// Puts attributes into an inode, as Linux does.
    fn inode(list: &[(u8, &[u8], &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0; 256];
        bytes[0x80] = 32;
        let ibody = &mut bytes[160..];
        ibody[..4].copy_from_slice(&0xEA02_0000_u32.to_le_bytes());
        let (mut entry, mut value) = (4, ibody.len());
        for (index, name, data) in list {
            value -= data.len().next_multiple_of(4);
            ibody[entry] = u8::try_from(name.len()).unwrap();
            ibody[entry + 1] = *index;
            let offset = if data.is_empty() { 0 } else { value - 4 };
            ibody[entry + 2..entry + 4]
                .copy_from_slice(&u16::try_from(offset).unwrap().to_le_bytes());
            ibody[entry + 8] = u8::try_from(data.len()).unwrap();
            ibody[entry + 16..entry + 16 + name.len()].copy_from_slice(name);
            ibody[value..value + data.len()].copy_from_slice(data);
            entry += (16 + name.len()).next_multiple_of(4);
        }
        bytes
    }

    fn list(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<Xattr> = Vec::new();
        parse_ibody_entries(&bytes[attributes(bytes)..], 12, &mut out).unwrap();
        out.iter()
            .map(|entry| (entry.name().into(), entry.value().into()))
            .collect()
    }

    #[test]
    fn the_other_attributes_stay() {
        let data = (7, &b"data"[..], &b"0123456789"[..]);
        let (a, b) = (
            (1, &b"a"[..], &b"first"[..]),
            (1, &b"bb"[..], &b"second"[..]),
        );
        for order in [[data, a, b], [a, data, b], [a, b, data]] {
            let mut bytes = inode(&order);
            remove_inline_attribute(&mut bytes, 12).unwrap();
            assert_eq!(
                list(&bytes),
                [
                    ("user.a".into(), b"first".to_vec()),
                    ("user.bb".into(), b"second".to_vec())
                ]
            );
            assert_eq!(bytes, inode(&[a, b]));
        }
        for only in [data, (7, b"data", b"")] {
            let mut bytes = inode(&[only]);
            remove_inline_attribute(&mut bytes, 12).unwrap();
            assert_eq!(bytes[160..], [0; 96]);
        }
    }
}
