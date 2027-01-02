//! The security descriptor of a new file.
//!
//! A new file gets the descriptor that Windows makes from the one of its parent
//! directory. `$Secure` has each descriptor one time. Its `$SII` index finds it
//! by its identifier, and its `$SDH` index by its hash.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_resize, try_to_vec, try_zeroed};

use super::attribute::{Body, kind};
use super::bytes::{append, long, offset16, offset32, put, short, u16_at, u32_at, u64_at, wide};
use super::index::{Index, data_entry, entry_data, entry_key};
use super::inode::Inode;
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek};

const SECURE_RECORD: u64 = 9;
const BY_ID: &[u8] = b"$\0S\0I\0I\0";
const BY_HASH: &[u8] = b"$\0S\0D\0H\0";
const DESCRIPTORS: &[u8] = b"$\0S\0D\0S\0";
/// The stream has each part of this size two times.
const PART: u64 = 256 * 1024;
const HEADER: usize = 20;
/// The largest descriptor that Windows stores.
const MAX_DESCRIPTOR: usize = 64 * 1024;
const FIRST_ID: u32 = 0x100;

const OBJECT_INHERIT: u8 = 0x01;
const CONTAINER_INHERIT: u8 = 0x02;
const NO_PROPAGATE: u8 = 0x04;
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;

/// `S-1-3-0` and `S-1-3-1`, which stand for the owner and the group of the file.
const CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
const CREATOR_GROUP: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0];

fn hash(descriptor: &[u8]) -> u32 {
    let (words, _) = descriptor.as_chunks::<4>();
    words.iter().fold(0, |hash: u32, word| {
        hash.rotate_left(3).wrapping_add(u32::from_le_bytes(*word))
    })
}

/// The key of a descriptor in the index of the hashes.
fn descriptor_key(hash: u32, id: u32) -> [u8; 8] {
    let mut key = [0; 8];
    put(&mut key, 0, &hash.to_le_bytes());
    put(&mut key, 4, &id.to_le_bytes());
    key
}

/// The security identifier in the standard information of a file.
pub(super) fn security_id(inode: &Inode) -> Option<u32> {
    u32_at(inode.value(kind::STANDARD_INFORMATION)?, 52).filter(|id| *id != 0)
}

/// Replaces the general rights with the rights of a file.
fn file_rights(mask: u32) -> u32 {
    const GENERIC: [(u32, u32); 4] = [
        (0x8000_0000, 0x0012_0089),
        (0x4000_0000, 0x0012_0116),
        (0x2000_0000, 0x0012_00A0),
        (0x1000_0000, 0x001F_01FF),
    ];
    let pairs = GENERIC.iter().filter(|(bit, _)| mask & bit != 0);
    pairs.fold(mask & 0x0FFF_FFFF, |mask, (_, rights)| mask | rights)
}

fn sid(descriptor: &[u8], at: usize) -> Option<&[u8]> {
    let start = offset32(descriptor, at).filter(|start| *start != 0)?;
    let count = usize::from(*descriptor.get(start + 1)?);
    descriptor.get(start..start + 8 + 4 * count)
}

fn acl(descriptor: &[u8], at: usize) -> Option<&[u8]> {
    let start = offset32(descriptor, at).filter(|start| *start != 0)?;
    let length = offset16(descriptor, start + 2)?;
    descriptor
        .get(start..start + length)
        .filter(|acl| acl.len() >= 8)
}

/// Adds the entries that a new file inherits from one entry of its parent.
fn inherit_entry(
    entry: &[u8],
    is_directory: bool,
    owners: (&[u8], &[u8]),
    result: &mut Vec<u8>,
) -> Result<u16> {
    /// The last type of an entry that has its identifier after the rights.
    const LAST_SIMPLE: u8 = 3;
    const LABEL: u8 = 0x11;

    let flags = entry[1];
    let goes_on = is_directory && flags & NO_PROPAGATE == 0;
    let applies = flags
        & if is_directory {
            CONTAINER_INHERIT
        } else {
            OBJECT_INHERIT
        }
        != 0;
    let only_passes = is_directory && !applies && flags & OBJECT_INHERIT != 0 && goes_on;
    if !applies && !only_passes {
        return Ok(0);
    }
    let inherit = flags & (OBJECT_INHERIT | CONTAINER_INHERIT);
    let keep = flags & !(OBJECT_INHERIT | CONTAINER_INHERIT | NO_PROPAGATE | INHERIT_ONLY);
    let mut add = |flags: u8, mask: Option<u32>, sid: Option<&[u8]>| -> Result<()> {
        let start = result.len();
        append(result, &entry[..8])?;
        append(result, sid.unwrap_or(&entry[8..]))?;
        result[start + 1] = flags;
        let length = short(result.len() - start);
        put(result, start + 2, &length.to_le_bytes());
        if let Some(mask) = mask {
            put(result, start + 4, &mask.to_le_bytes());
        }
        Ok(())
    };
    let mask = u32_at(entry, 4).unwrap_or(0);
    let is_simple = entry[0] <= LAST_SIMPLE;
    let real_mask = if is_simple { file_rights(mask) } else { mask };
    let real_sid = match &entry[8..] {
        sid if is_simple && sid == CREATOR_OWNER => Some(owners.0),
        sid if is_simple && sid == CREATOR_GROUP => Some(owners.1),
        _ => None,
    };
    let passes = if goes_on { inherit } else { 0 };
    if only_passes {
        add(keep | inherit | INHERIT_ONLY | INHERITED, None, None)?;
        return Ok(1);
    }
    let is_changed = real_mask != mask || real_sid.is_some();
    if passes != 0 && is_changed && entry[0] != LABEL {
        // The children of the directory must get the original entry.
        add(keep | INHERITED, Some(real_mask), real_sid)?;
        add(keep | passes | INHERIT_ONLY | INHERITED, None, None)?;
        return Ok(2);
    }
    add(keep | passes | INHERITED, Some(real_mask), real_sid)?;
    Ok(1)
}

/// Makes the list of a new file, or `None` if the parent passes nothing on.
fn inherit_list(
    list: &[u8],
    is_directory: bool,
    owners: (&[u8], &[u8]),
) -> Result<Option<Vec<u8>>> {
    let mut result = try_to_vec(&list[..8])?;
    let mut count = 0;
    let mut rest = &list[8..];
    for _ in 0..u16_at(list, 4).unwrap_or(0) {
        let length = offset16(rest, 2).filter(|length| *length >= 16);
        let Some(entry) = length.and_then(|length| rest.get(..length)) else {
            break;
        };
        rest = &rest[entry.len()..];
        count += inherit_entry(entry, is_directory, owners, &mut result)?;
    }
    if count == 0 || result.len() > usize::from(u16::MAX) {
        return Ok(None);
    }
    let length = short(result.len());
    put(&mut result, 2, &length.to_le_bytes());
    put(&mut result, 4, &count.to_le_bytes());
    Ok(Some(result))
}

/// Makes the descriptor of a new file, or `None` if it is the one of the parent.
pub(super) fn inherit(parent: &[u8], is_directory: bool) -> Result<Option<Vec<u8>>> {
    const SYSTEM_LIST: u16 = 0x0010;
    const USER_LIST: u16 = 0x0004;
    const KEPT: u16 = 0x8000 | 0x0400 | 0x0800;

    let (Some(owner), Some(group)) = (sid(parent, 4), sid(parent, 8)) else {
        return Ok(None);
    };
    let Some(list) = acl(parent, 16) else {
        return Ok(None);
    };
    let Some(list) = inherit_list(list, is_directory, (owner, group))? else {
        return Ok(None);
    };
    let system = match acl(parent, 12) {
        Some(list) => inherit_list(list, is_directory, (owner, group))?,
        None => None,
    };
    let mut control = u16_at(parent, 2).unwrap_or(0) & KEPT | USER_LIST | 0x8000;
    let mut result = try_zeroed(20)?;
    result[0] = 1;
    if let Some(system) = system {
        control |= SYSTEM_LIST;
        let start = long(result.len());
        put(&mut result, 12, &start.to_le_bytes());
        append(&mut result, &system)?;
    }
    put(&mut result, 2, &control.to_le_bytes());
    for (at, part) in [(16, &list[..]), (4, owner), (8, group)] {
        let start = long(result.len());
        put(&mut result, at, &start.to_le_bytes());
        append(&mut result, part)?;
    }
    Ok(Some(result))
}

impl Volume {
    /// Returns the security identifier for a new file in `parent`.
    pub(super) fn inherited_security<T: Disk>(
        &mut self,
        fs: &mut T,
        parent: &Inode,
        is_directory: bool,
    ) -> Result<u32> {
        let parent_id = security_id(parent);
        if let (Some(id), Some((cached, kind, result))) = (parent_id, self.security_cache)
            && (id, is_directory) == (cached, kind)
        {
            return Ok(result);
        }
        let own = parent.find(kind::SECURITY_DESCRIPTOR, &[]);
        let descriptor = match (parent_id, own) {
            (Some(id), _) => self.descriptor(fs, id)?,
            (None, Some(own)) => self.load_value(fs, own, wide(MAX_DESCRIPTOR))?,
            (None, None) => return Ok(0),
        };
        let result = match (inherit(&descriptor, is_directory)?, parent_id) {
            (None, Some(id)) => id,
            (None, None) => self.add_descriptor(fs, &descriptor)?,
            (Some(descriptor), _) => self.add_descriptor(fs, &descriptor)?,
        };
        if let Some(id) = parent_id {
            self.security_cache = Some((id, is_directory, result));
        }
        Ok(result)
    }

    fn secure_index<T: Read + Seek>(&self, fs: &mut T, name: &'static [u8]) -> Result<Index> {
        self.open_index(self.load_inode(fs, SECURE_RECORD)?, name)
    }

    /// Reads the descriptor of an identifier.
    fn descriptor<T: Read + Seek>(&self, fs: &mut T, id: u32) -> Result<Vec<u8>> {
        let index = self.secure_index(fs, BY_ID)?;
        let damaged = || {
            index
                .inode
                .damaged("it has no descriptor for an identifier")
        };
        let entry = index
            .get(self, fs, &id.to_le_bytes())?
            .ok_or_else(damaged)?;
        let header = entry_data(&entry).ok_or_else(damaged)?;
        self.stored_descriptor(fs, &index.inode, header)
    }

    /// Reads the descriptor that the header in an index entry describes.
    fn stored_descriptor<T: Read + Seek>(
        &self,
        fs: &mut T,
        secure: &Inode,
        header: &[u8],
    ) -> Result<Vec<u8>> {
        let damaged = || secure.damaged("its descriptors are invalid");
        let offset = u64_at(header, 8).ok_or_else(damaged)?;
        let length = offset32(header, 16).and_then(|length| length.checked_sub(HEADER));
        let length = length.filter(|length| *length <= MAX_DESCRIPTOR);
        let stream = secure.find(kind::DATA, DESCRIPTORS).ok_or_else(damaged)?;
        let mut descriptor = try_zeroed(length.ok_or_else(damaged)?)?;
        let start = offset.checked_add(wide(HEADER)).ok_or_else(damaged)?;
        self.read_value(fs, stream, start, &mut descriptor)?;
        Ok(descriptor)
    }

    /// Returns the identifier of a descriptor, and stores it if it is new.
    fn add_descriptor<T: Disk>(&mut self, fs: &mut T, descriptor: &[u8]) -> Result<u32> {
        let hash = hash(descriptor);
        let by_hash = self.secure_index(fs, BY_HASH)?;
        // Different descriptors can have one hash.
        let mut first = 0;
        loop {
            let found = by_hash.at_least(self, fs, &descriptor_key(hash, first))?;
            let Some(entry) = found.filter(|entry| u32_at(entry_key(entry), 0) == Some(hash))
            else {
                break;
            };
            let id = u32_at(entry_key(&entry), 4).unwrap_or(0);
            let header = entry_data(&entry).unwrap_or(&[]);
            if self.stored_descriptor(fs, &by_hash.inode, header)? == descriptor {
                return Ok(id);
            }
            first = id.saturating_add(1);
        }

        let by_id = self.open_index(by_hash.inode, BY_ID)?;
        let last = by_id.last(self, fs)?;
        let last = last.and_then(|entry| {
            let header = entry_data(&entry)?;
            let end = u64_at(header, 8)? + u64::from(u32_at(header, 16)?);
            Some((u32_at(entry_key(&entry), 0)?, end))
        });
        let (id, end) = match last {
            Some((id, end)) => (id.checked_add(1).ok_or(NtfsError::DiskFull)?, end),
            None => (FIRST_ID, 0),
        };
        let length = HEADER + descriptor.len();
        let mut offset = end.next_multiple_of(16);
        if offset % PART + wide(length) > PART {
            // The next part is after the copy of this one.
            offset = (offset / PART + 2) * PART;
        }
        let mut stored = Vec::new();
        append(&mut stored, &hash.to_le_bytes())?;
        append(&mut stored, &id.to_le_bytes())?;
        append(&mut stored, &offset.to_le_bytes())?;
        append(&mut stored, &long(length).to_le_bytes())?;
        append(&mut stored, descriptor)?;

        let mut inode = by_id.inode;
        self.append_descriptor(fs, &mut inode, offset, &stored)?;
        let header = &stored[..HEADER];
        let mut by_id = self.open_index(inode, BY_ID)?;
        by_id.insert(self, fs, &data_entry(&id.to_le_bytes(), header, &[])?)?;
        let mut by_hash = self.open_index(by_id.inode, BY_HASH)?;
        let key = descriptor_key(hash, id);
        by_hash.insert(self, fs, &data_entry(&key, header, b"I\0I\0")?)?;
        self.store_inode(fs, &mut by_hash.inode)?;
        Ok(id)
    }

    /// Writes a descriptor and its copy to the stream of the descriptors.
    fn append_descriptor<T: Disk>(
        &mut self,
        fs: &mut T,
        secure: &mut Inode,
        offset: u64,
        stored: &[u8],
    ) -> Result<()> {
        let damaged = secure.damaged("it has no stream for the descriptors");
        let Some(Body::Mapped(mapped)) = secure
            .find_mut(kind::DATA, DESCRIPTORS)
            .map(|attribute| &mut attribute.body)
        else {
            return Err(damaged);
        };
        let size = offset + PART + wide(stored.len());
        let missing = size
            .div_ceil(self.cluster_size)
            .saturating_sub(mapped.runs.length());
        self.allocate(fs, &mut mapped.runs, missing)?;
        // No index entry names this part of the stream yet.
        if size > mapped.initialized {
            let start = mapped.initialized;
            mapped
                .runs
                .clear(fs, self.cluster_size, start, size - start)?;
        }
        for offset in [offset, offset + PART] {
            mapped.runs.write(fs, self.cluster_size, offset, stored)?;
        }
        mapped.size = mapped.size.max(size);
        mapped.initialized = mapped.initialized.max(size);
        Ok(())
    }
}

/// Makes the content of `$STANDARD_INFORMATION` for a new file.
pub(super) fn standard_information(time: u64, attributes: u32, security: u32) -> Result<Vec<u8>> {
    let mut value = Vec::new();
    try_resize(&mut value, 72)?;
    for at in [0, 8, 16, 24] {
        put(&mut value, at, &time.to_le_bytes());
    }
    put(&mut value, 32, &attributes.to_le_bytes());
    put(&mut value, 52, &security.to_le_bytes());
    Ok(value)
}
