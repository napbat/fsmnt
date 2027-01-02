//! The keys and the values of the records in the catalog.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_to_vec, try_zeroed};

use super::bytes::{array, put, u16_at, u32_at, u64_at};
use crate::catalog::JObjType;
use crate::directory::{DREC_TYPE_MASK, J_DREC_VAL_SIZE};
use crate::error::{ApfsError, Result};
use crate::extended_field::{
    DREC_EXT_TYPE_SIBLING_ID, INO_EXT_TYPE_DSTREAM, INO_EXT_TYPE_NAME, INO_EXT_TYPE_SPARSE_BYTES,
};
use crate::inode::{FileType, InodeFlags, J_INODE_VAL_SIZE};
use crate::unicode::name_hash;

/// The name is not for a copy of the file.
const DO_NOT_COPY: u8 = 0x02;
const CHILDREN_INHERIT: u8 = 0x08;
const SYSTEM_FIELD: u8 = 0x20;
/// The names that directories and attributes can have, in bytes.
pub(super) const MAX_NAME: usize = 255;

/// Makes the key of a record that an object has only one time.
pub(super) fn key(object: u64, kind: JObjType) -> [u8; 8] {
    (object | u64::from(kind.as_value()) << 60).to_le_bytes()
}

/// Makes the key of a record with a number: an offset or the identifier of a link.
pub(super) fn numbered_key(object: u64, kind: JObjType, number: u64) -> [u8; 16] {
    super::change::pair(u64::from_le_bytes(key(object, kind)), number)
}

/// How the directories of a volume store and compare names.
#[derive(Clone, Copy, Debug)]
pub(super) struct NameRule {
    pub(super) is_hashed: bool,
    pub(super) folds_case: bool,
}

/// Makes the key of a name in a directory.
pub(super) fn name_key(directory: u64, name: &str, rule: NameRule) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(13 + name.len())?;
    bytes.extend_from_slice(&key(directory, JObjType::DirRec));
    if rule.is_hashed {
        bytes.extend_from_slice(&name_hash(name, rule.folds_case).to_le_bytes());
    } else {
        bytes.extend_from_slice(&length_of(name)?.to_le_bytes());
    }
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

/// The length of a name with the zero at its end.
fn length_of(name: &str) -> Result<u16> {
    u16::try_from(name.len() + 1).map_err(|_| ApfsError::InvalidName)
}

/// Returns the name in the key of a directory entry, without the zero at its end.
pub(super) fn name_of(key: &[u8], rule: NameRule) -> &[u8] {
    let start = if rule.is_hashed { 12 } else { 10 };
    let name = key.get(start..).unwrap_or_default();
    name.strip_suffix(&[0]).unwrap_or(name)
}

/// Makes the key of an extended attribute.
pub(super) fn attribute_key(object: u64, name: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(11 + name.len())?;
    bytes.extend_from_slice(&key(object, JObjType::Xattr));
    bytes.extend_from_slice(&length_of(name)?.to_le_bytes());
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

/// Makes the record of a name of a file with several names.
pub(super) fn sibling(parent: u64, name: &[u8]) -> Result<Vec<u8>> {
    let length = u16::try_from(name.len() + 1).map_err(|_| ApfsError::InvalidName)?;
    let mut bytes = try_zeroed(11 + name.len())?;
    put(&mut bytes, 0, parent.to_le_bytes());
    put(&mut bytes, 8, length.to_le_bytes());
    bytes[10..10 + name.len()].copy_from_slice(name);
    Ok(bytes)
}

/// Extended fields, which follow the record at `start`.
fn fields(record: &[u8], start: usize) -> Result<Fields<'_>> {
    let region = record.get(start..).unwrap_or_default();
    let count = if region.is_empty() {
        0
    } else {
        usize::from(u16_at(region, 0)?)
    };
    Ok(Fields {
        region,
        count,
        index: 0,
        place: 4 + count * 4,
    })
}

struct Field<'r> {
    kind: u8,
    flags: u8,
    data: &'r [u8],
}

struct Fields<'r> {
    region: &'r [u8],
    count: usize,
    index: usize,
    place: usize,
}

impl<'r> Iterator for Fields<'r> {
    type Item = Result<Field<'r>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index == self.count {
            return None;
        }
        let field = (|| {
            let [kind, flags, low, high] = array(self.region, 4 + self.index * 4)?;
            let length = usize::from(u16::from_le_bytes([low, high]));
            let data = self.region.get(self.place..self.place + length);
            let data = data.ok_or(ApfsError::Malformed {
                structure: "x_field_t",
                reason: "a field is longer than its record",
            })?;
            self.place += length.next_multiple_of(8);
            Ok(Field { kind, flags, data })
        })();
        self.index = if field.is_ok() {
            self.index + 1
        } else {
            self.count
        };
        Some(field)
    }
}

fn field(record: &[u8], start: usize, kind: u8) -> Result<Option<&[u8]>> {
    for field in fields(record, start)? {
        let field = field?;
        if field.kind == kind {
            return Ok(Some(field.data));
        }
    }
    Ok(None)
}

/// Returns the record with another value of a field, or without the field.
fn with_field(record: &[u8], start: usize, kind: u8, new: Option<(u8, &[u8])>) -> Result<Vec<u8>> {
    let mut list = Vec::new();
    let mut is_stored = false;
    let old = fields(record, start)?;
    list.try_reserve_exact(old.count + 1)?;
    for field in old {
        let field = field?;
        if field.kind != kind {
            list.push(field);
        } else if let Some((flags, data)) = new {
            is_stored = true;
            list.push(Field { kind, flags, data });
        }
    }
    if let Some((flags, data)) = new.filter(|_| !is_stored) {
        list.push(Field { kind, flags, data });
    }
    let used: usize = list
        .iter()
        .map(|field| field.data.len().next_multiple_of(8))
        .sum();
    let length = if list.is_empty() {
        0
    } else {
        4 + list.len() * 4 + used
    };
    let mut bytes = try_zeroed(start + length)?;
    bytes[..start].copy_from_slice(&record[..start]);
    if list.is_empty() {
        return Ok(bytes);
    }
    let short = |value: usize| u16::try_from(value).map_err(|_| ApfsError::NoSpace);
    put(&mut bytes, start, short(list.len())?.to_le_bytes());
    put(&mut bytes, start + 2, short(used)?.to_le_bytes());
    let mut place = start + 4 + list.len() * 4;
    for (index, field) in list.iter().enumerate() {
        let descriptor = start + 4 + index * 4;
        put(&mut bytes, descriptor, [field.kind, field.flags]);
        put(
            &mut bytes,
            descriptor + 2,
            short(field.data.len())?.to_le_bytes(),
        );
        bytes[place..place + field.data.len()].copy_from_slice(field.data);
        place += field.data.len().next_multiple_of(8);
    }
    Ok(bytes)
}

/// A directory entry, without its key.
pub(super) struct EntryRecord(pub(super) Vec<u8>);

impl EntryRecord {
    pub(super) fn new(object: u64, kind: FileType, time: u64) -> Result<Self> {
        let mut bytes = try_zeroed(J_DREC_VAL_SIZE)?;
        put(&mut bytes, 0, object.to_le_bytes());
        put(&mut bytes, 8, time.to_le_bytes());
        put(&mut bytes, 16, entry_kind(kind).to_le_bytes());
        Ok(Self(bytes))
    }

    pub(super) fn object(&self) -> Result<u64> {
        u64_at(&self.0, 0)
    }

    pub(super) fn is_directory(&self) -> Result<bool> {
        Ok(u16_at(&self.0, 16)? & DREC_TYPE_MASK == entry_kind(FileType::Directory))
    }

    /// The identifier of this name, if the file had several names at a time.
    pub(super) fn sibling(&self) -> Result<Option<u64>> {
        let data = field(&self.0, J_DREC_VAL_SIZE, DREC_EXT_TYPE_SIBLING_ID)?;
        data.map(|data| u64_at(data, 0)).transpose()
    }

    pub(super) fn set_sibling(&mut self, sibling: u64) -> Result<()> {
        let data = sibling.to_le_bytes();
        let new = Some((0, &data[..]));
        self.0 = with_field(&self.0, J_DREC_VAL_SIZE, DREC_EXT_TYPE_SIBLING_ID, new)?;
        Ok(())
    }
}

/// The type of a file in a directory entry: that of the mode, without its last bits.
fn entry_kind(kind: FileType) -> u16 {
    mode_of(kind) >> 12
}

pub(super) const fn mode_of(kind: FileType) -> u16 {
    match kind {
        FileType::Fifo => 0o010_000,
        FileType::CharDevice => 0o020_000,
        FileType::Directory => 0o040_000,
        FileType::BlockDevice => 0o060_000,
        FileType::Regular => 0o100_000,
        FileType::Symlink => 0o120_000,
        FileType::Socket => 0o140_000,
        FileType::Whiteout => 0o160_000,
        FileType::Unknown(mode) => mode,
    }
}

// The offsets in an inode.
const PARENT: usize = 0;
const PRIVATE: usize = 8;
pub(super) const CREATED: usize = 16;
pub(super) const MODIFIED: usize = 24;
pub(super) const CHANGED: usize = 32;
pub(super) const ACCESSED: usize = 40;
const FLAGS: usize = 48;
const LINKS: usize = 56;
const GENERATION: usize = 64;
const BSD_FLAGS: usize = 68;
pub(super) const OWNER: usize = 72;
pub(super) const GROUP: usize = 76;
const MODE: usize = 80;

/// The user cannot change the file (`UF_COMPRESSED`): its content is an attribute.
const COMPRESSED: u32 = 0x20;

/// The size of a data stream, and what it uses.
#[derive(Clone, Copy, Debug)]
pub(super) struct Stream {
    pub(super) size: u64,
    /// The bytes of its extents, with the holes.
    pub(super) allocated: u64,
    pub(super) holes: u64,
}

/// An inode.
pub(super) struct InodeRecord(pub(super) Vec<u8>);

impl InodeRecord {
    pub(super) fn parse(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < J_INODE_VAL_SIZE {
            return Err(ApfsError::Truncated {
                structure: "j_inode_val_t",
                expected: J_INODE_VAL_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }

    /// Makes an inode without times and without an owner.
    pub(super) fn new(object: u64, parent: u64, mode: u16, name: &str) -> Result<Self> {
        let mut inode = Self(try_zeroed(J_INODE_VAL_SIZE)?);
        inode.set_u64(PRIVATE, object);
        inode.set_flags(InodeFlags::NO_RSRC_FORK);
        put(&mut inode.0, MODE, mode.to_le_bytes());
        inode.set_name(parent, name.as_bytes())?;
        Ok(inode)
    }

    fn u64(&self, offset: usize) -> u64 {
        u64_at(&self.0, offset).unwrap_or(0)
    }

    pub(super) fn set_u64(&mut self, offset: usize, value: u64) {
        put(&mut self.0, offset, value.to_le_bytes());
    }

    pub(super) fn set_u32(&mut self, offset: usize, value: u32) {
        put(&mut self.0, offset, value.to_le_bytes());
    }

    pub(super) fn parent(&self) -> u64 {
        self.u64(PARENT)
    }

    /// The identifier of the data stream.
    pub(super) fn stream_id(&self) -> u64 {
        self.u64(PRIVATE)
    }

    pub(super) fn set_stream_id(&mut self, id: u64) {
        self.set_u64(PRIVATE, id);
    }

    pub(super) fn mode(&self) -> u16 {
        u16_at(&self.0, MODE).unwrap_or(0)
    }

    pub(super) fn set_permissions(&mut self, permissions: u16) {
        let mode = self.mode() & !0o7777 | permissions & 0o7777;
        put(&mut self.0, MODE, mode.to_le_bytes());
    }

    pub(super) fn kind(&self) -> FileType {
        FileType::from_mode(self.mode())
    }

    pub(super) fn is_directory(&self) -> bool {
        self.kind() == FileType::Directory
    }

    pub(super) fn flags(&self) -> InodeFlags {
        InodeFlags::from_bits_retain(self.u64(FLAGS))
    }

    pub(super) fn set_flags(&mut self, flags: InodeFlags) {
        self.set_u64(FLAGS, flags.bits());
    }

    pub(super) fn is_compressed(&self) -> bool {
        u32_at(&self.0, BSD_FLAGS).is_ok_and(|flags| flags & COMPRESSED != 0)
    }

    /// The number of names, or of the entries of a directory.
    pub(super) fn links(&self) -> u32 {
        u32_at(&self.0, LINKS).unwrap_or(0)
    }

    pub(super) fn set_links(&mut self, links: u32) {
        self.set_u32(LINKS, links);
    }

    /// Counts a change of the file or of its content.
    pub(super) fn count_change(&mut self) {
        let generation = u32_at(&self.0, GENERATION).unwrap_or(0);
        self.set_u32(GENERATION, generation.wrapping_add(1));
    }

    /// The name that the file got first, without the zero at its end.
    pub(super) fn name(&self) -> Result<&[u8]> {
        let name = field(&self.0, J_INODE_VAL_SIZE, INO_EXT_TYPE_NAME)?.unwrap_or_default();
        Ok(name.strip_suffix(&[0]).unwrap_or(name))
    }

    pub(super) fn set_name(&mut self, parent: u64, name: &[u8]) -> Result<()> {
        let mut data = try_zeroed(name.len() + 1)?;
        data[..name.len()].copy_from_slice(name);
        self.set_u64(PARENT, parent);
        self.set_field(INO_EXT_TYPE_NAME, Some((DO_NOT_COPY, &data)))
    }

    pub(super) fn set_field(&mut self, kind: u8, new: Option<(u8, &[u8])>) -> Result<()> {
        self.0 = with_field(&self.0, J_INODE_VAL_SIZE, kind, new)?;
        Ok(())
    }

    /// The size of the content, if the file ever had one.
    pub(super) fn size(&self) -> Result<Option<u64>> {
        let stream = field(&self.0, J_INODE_VAL_SIZE, INO_EXT_TYPE_DSTREAM)?;
        stream.map(|stream| u64_at(stream, 0)).transpose()
    }

    pub(super) fn set_stream(&mut self, stream: Stream, written: u64) -> Result<()> {
        let old = field(&self.0, J_INODE_VAL_SIZE, INO_EXT_TYPE_DSTREAM)?;
        let mut data = match old {
            Some(old) if old.len() >= 40 => try_to_vec(old)?,
            _ => try_zeroed(40)?,
        };
        put(&mut data, 0, stream.size.to_le_bytes());
        put(&mut data, 8, stream.allocated.to_le_bytes());
        let total = u64_at(&data, 24)?.wrapping_add(written);
        put(&mut data, 24, total.to_le_bytes());
        self.set_field(INO_EXT_TYPE_DSTREAM, Some((SYSTEM_FIELD, &data)))?;

        let holes = stream.holes.to_le_bytes();
        let field = (SYSTEM_FIELD | CHILDREN_INHERIT, &holes[..]);
        let is_sparse = stream.holes != 0;
        self.set_field(INO_EXT_TYPE_SPARSE_BYTES, is_sparse.then_some(field))?;
        let mut flags = self.flags();
        flags.set(InodeFlags::IS_SPARSE, is_sparse);
        self.set_flags(flags);
        Ok(())
    }
}
