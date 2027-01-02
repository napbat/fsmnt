//! The names of a file: its `$FILE_NAME` attributes, and the entries in the
//! indexes of its parent directories.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use super::attribute::{Attribute, kind};
use super::bytes::{put, u32_at, u64_at};
use super::index::{FILE_NAMES, Index, NAME_OFFSET, entry_key, key_name, name_entry};
use super::inode::{Inode, record_number};
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::helpers::utf16le_units;
use crate::io::{Read, Seek};
use crate::structured_values::NtfsFileAttributeFlags;

/// Which programs see a name.
pub(super) mod namespace {
    /// A name that has no short form.
    pub(in crate::write) const POSIX: u8 = 0;
    /// A long name with a short form.
    pub(in crate::write) const LONG: u8 = 1;
    /// The short form.
    pub(in crate::write) const SHORT: u8 = 2;
    /// A name that is its own short form.
    pub(in crate::write) const BOTH: u8 = 3;
}

const MAX_NAME: usize = 255;
/// The bytes of a name key that come from the file itself.
const INFORMATION: core::ops::Range<usize> = 8..64;

/// An entry of a directory.
#[derive(Debug)]
pub(super) struct Found {
    /// The reference to the file.
    pub(super) reference: u64,
    pub(super) key: Vec<u8>,
}

/// Checks a name, and returns it in UTF-16LE.
pub(super) fn encode_name(name: &str) -> Result<Vec<u8>> {
    let is_invalid = |character: char| {
        character < ' '
            || matches!(
                character,
                '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|'
            )
    };
    // Windows removes a space or a dot at the end, so it cannot open such a name.
    if name.is_empty() || name.ends_with([' ', '.']) || name.contains(is_invalid) {
        return Err(NtfsError::InvalidName);
    }
    encode_units(name)
}

/// Checks the name of a stream, and returns it in UTF-16LE.
pub(super) fn encode_stream_name(name: &str) -> Result<Vec<u8>> {
    if name.contains(['\0', '/', ':', '\\']) {
        return Err(NtfsError::InvalidName);
    }
    encode_units(name)
}

fn encode_units(name: &str) -> Result<Vec<u8>> {
    let count = name.encode_utf16().count();
    if count > MAX_NAME {
        return Err(NtfsError::InvalidName);
    }
    let mut result = Vec::new();
    result.try_reserve_exact(2 * count)?;
    result.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
    Ok(result)
}

/// Encodes a name for a search. A name that cannot exist is not found.
pub(super) fn searched_name(name: &str) -> Result<Vec<u8>> {
    match encode_units(name) {
        Err(NtfsError::InvalidName) => Err(NtfsError::NotFound),
        name => name,
    }
}

fn is_short_character(unit: u8) -> bool {
    unit.is_ascii_alphanumeric() || b"$%'-_@~`!(){}^#&".contains(&unit)
}

/// Whether a name has the form of MS-DOS: eight characters, and three after a
/// dot.
fn is_short(name: &[u8]) -> bool {
    let mut lengths = [0_usize; 2];
    let mut part = 0;
    for unit in utf16le_units(name) {
        match u8::try_from(unit) {
            Ok(b'.') if part == 0 => part = 1,
            Ok(unit) if is_short_character(unit) => lengths[part] += 1,
            _ => return false,
        }
    }
    (1..=8).contains(&lengths[0]) && lengths[1] <= 3 && (part == 0 || lengths[1] > 0)
}

/// Makes the short name with the number `attempt` for a long name.
fn short_name(name: &[u8], attempt: u32) -> Result<Vec<u8>> {
    /// After this number of names, the name gets a hash.
    const SIMPLE: u32 = 4;

    let units = || utf16le_units(name);
    let count = name.len() / 2;
    let dot = units()
        .enumerate()
        .filter(|(_, unit)| *unit == u16::from(b'.'));
    let dot = dot.last().map(|(at, _)| at).filter(|at| *at > 0);
    let character = |unit: u16| match u8::try_from(unit) {
        Ok(b' ' | b'.') => None,
        Ok(unit) if is_short_character(unit) => Some(unit.to_ascii_uppercase()),
        _ => Some(b'_'),
    };
    let base_end = dot.unwrap_or(count);
    let mut text = Vec::new();
    text.try_reserve(24)?;
    let base = units().take(base_end).filter_map(character);
    text.extend(base.take(if attempt <= SIMPLE { 6 } else { 2 }));
    let mut number = attempt;
    if attempt > SIMPLE {
        let hash = units().fold(0_u32, |hash, unit| {
            hash.wrapping_mul(37).wrapping_add(u32::from(unit))
        });
        let hash = hash.wrapping_add((attempt - SIMPLE - 1) / 9);
        for shift in [12, 8, 4, 0] {
            let digit = char::from_digit(hash >> shift & 15, 16).unwrap_or('0');
            text.extend(u8::try_from(digit).map(|digit| digit.to_ascii_uppercase()));
        }
        number = (attempt - SIMPLE - 1) % 9 + 1;
    }
    text.push(b'~');
    text.extend(char::from_digit(number, 10).and_then(|digit| u8::try_from(digit).ok()));
    if let Some(dot) = dot {
        let start = text.len();
        text.push(b'.');
        text.extend(units().skip(dot + 1).filter_map(character).take(3));
        if text.len() == start + 1 {
            text.truncate(start);
        }
    }
    let mut result = Vec::new();
    result.try_reserve_exact(2 * text.len())?;
    result.extend(text.iter().flat_map(|unit| [*unit, 0]));
    Ok(result)
}

/// The content of the `$FILE_NAME` attribute with the best name of a file.
pub(super) fn best_name(inode: &Inode) -> Option<&[u8]> {
    let names = || inode.of_kind(kind::FILE_NAME).filter_map(Attribute::value);
    let is_long = |key: &&[u8]| key.get(65) != Some(&namespace::SHORT);
    names()
        .find(is_long)
        .or_else(|| names().next())
        .filter(|key| key.len() >= NAME_OFFSET)
}

/// Sets the time of a content change of a file.
pub(super) fn touch(inode: &mut Inode, time: u64, is_data: bool) {
    let Some(information) = inode.value_mut(kind::STANDARD_INFORMATION, &[]) else {
        return;
    };
    if information.len() < 36 {
        return;
    }
    if is_data {
        put(information, 8, &time.to_le_bytes());
    }
    put(information, 16, &time.to_le_bytes());
}

pub(super) fn file_attributes(inode: &Inode) -> NtfsFileAttributeFlags {
    let information = inode.value(kind::STANDARD_INFORMATION);
    let bits = information.and_then(|value| u32_at(value, 32)).unwrap_or(0);
    NtfsFileAttributeFlags::from_bits_retain(bits)
}

impl Volume {
    /// The part of a name key that comes from the file: its times, sizes and
    /// attributes.
    fn information(&self, inode: &Inode) -> [u8; 56] {
        const DIRECTORY: u32 = 0x1000_0000;
        const VIEW_INDEX: u32 = 0x2000_0000;

        let mut result = [0; 56];
        let information = inode.value(kind::STANDARD_INFORMATION).unwrap_or(&[]);
        if let Some(times) = information.get(..32) {
            put(&mut result, 0, times);
        }
        let data = inode.find(kind::DATA, &[]);
        if let Some(data) = data.filter(|_| !inode.is_directory()) {
            let allocated = data.allocated(self.cluster_size);
            put(&mut result, 32, &allocated.to_le_bytes());
            put(&mut result, 40, &data.size().to_le_bytes());
        }
        let mut flags = file_attributes(inode).bits();
        if inode.is_directory() {
            flags |= DIRECTORY;
        }
        if inode.has_view_index() {
            flags |= VIEW_INDEX;
        }
        put(&mut result, 48, &flags.to_le_bytes());
        // The tag of a reparse point, or the size of the extended attributes.
        let tag = inode
            .value(kind::REPARSE_POINT)
            .and_then(|value| value.get(..4));
        let ea = inode
            .value(kind::EA_INFORMATION)
            .and_then(|value| value.get(..2));
        if let Some(extra) = tag.or(ea) {
            put(&mut result, 52, extra);
        }
        result
    }

    fn name_key(&self, parent: u64, inode: &Inode, space: u8, name: &[u8]) -> Result<Vec<u8>> {
        let mut key = try_zeroed(NAME_OFFSET + name.len())?;
        put(&mut key, 0, &parent.to_le_bytes());
        put(&mut key, 8, &self.information(inode));
        key[64] = u8::try_from(name.len() / 2).map_err(|_| NtfsError::InvalidName)?;
        key[65] = space;
        put(&mut key, NAME_OFFSET, name);
        Ok(key)
    }

    /// Finds a name in a directory. A name with the same case is better than
    /// another one.
    pub(super) fn find_name<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: &Index,
        name: &[u8],
    ) -> Result<Option<Found>> {
        let exact = directory.find(self, fs, |key| self.compare_names(name, key_name(key)))?;
        let entry = match exact {
            Some(entry) => Some(entry),
            None => directory.find(self, fs, |key| {
                self.compare_names_without_case(name, key_name(key))
            })?,
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let reference = u64_at(&entry, 0).unwrap_or(0);
        Ok(Some(Found {
            reference,
            key: try_to_vec(entry_key(&entry))?,
        }))
    }

    /// Whether the volume makes short names.
    ///
    /// Windows keeps this setting in its registry or in a place without a
    /// description. So the names in the root directory decide: if one of them has
    /// a short form, new names get one too.
    pub(super) fn has_short_names<T: Read + Seek>(&self, fs: &mut T, root: &Index) -> Result<bool> {
        const MAX_NODES: usize = 64;
        root.any(self, fs, MAX_NODES, |entry| {
            entry_key(entry).get(65) == Some(&namespace::SHORT)
        })
    }

    /// Gives `inode` a name in the directory with the number `parent`. The caller
    /// has checked that no other file has the name, and it stores `inode`.
    pub(super) fn add_name<T: Disk>(
        &mut self,
        fs: &mut T,
        parent: u64,
        inode: &mut Inode,
        name: &[u8],
        time: u64,
    ) -> Result<()> {
        let parent = self.load_inode(fs, parent)?;
        let parent_reference = parent.reference();
        let mut index = self.open_index(parent, FILE_NAMES)?;
        let mut names = Vec::new();
        if is_short(name) {
            try_push(&mut names, (namespace::BOTH, try_to_vec(name)?))?;
        } else if self.makes_short_names {
            try_push(&mut names, (namespace::LONG, try_to_vec(name)?))?;
            let short = self.free_short_name(fs, &index, name)?;
            try_push(&mut names, (namespace::SHORT, short))?;
        } else {
            try_push(&mut names, (namespace::POSIX, try_to_vec(name)?))?;
        }
        for (space, name) in names {
            let key = self.name_key(parent_reference, inode, space, &name)?;
            index.insert(self, fs, &name_entry(inode.reference(), &key)?)?;
            let attribute = Attribute::resident(kind::FILE_NAME, Vec::new(), key);
            self.add_attribute(inode, attribute)?;
        }
        touch(&mut index.inode, time, true);
        self.store_inode(fs, &mut index.inode)
    }

    fn free_short_name<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: &Index,
        name: &[u8],
    ) -> Result<Vec<u8>> {
        for attempt in 1..100_000 {
            let short = short_name(name, attempt)?;
            if self.find_name(fs, directory, &short)?.is_none() {
                return Ok(short);
            }
        }
        Err(NtfsError::AlreadyExists)
    }

    /// Removes the name of `inode` that `key` has, with its short or long form.
    /// The caller stores `inode`.
    pub(super) fn remove_name<T: Disk>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
        key: &[u8],
        time: u64,
    ) -> Result<()> {
        let parent = u64_at(key, 0).ok_or_else(|| inode.damaged("it has an invalid name"))?;
        let partner = match key.get(65) {
            Some(&namespace::LONG) => Some(namespace::SHORT),
            Some(&namespace::SHORT) => Some(namespace::LONG),
            _ => None,
        };
        let mut index = self.open_index(self.load_reference(fs, parent)?, FILE_NAMES)?;
        let mut removed = 0;
        let mut at = 0;
        while let Some(attribute) = inode.attributes.get(at) {
            let old = attribute
                .value()
                .filter(|_| attribute.kind == kind::FILE_NAME);
            let is_removed = old.is_some_and(|old| {
                let is_same = key_name(old) == key_name(key) && old.get(65) == key.get(65);
                let is_partner = partner.is_some() && old.get(65) == partner.as_ref();
                u64_at(old, 0) == Some(parent) && (is_same || is_partner)
            });
            if !is_removed {
                at += 1;
                continue;
            }
            let attribute = inode.attributes.remove(at);
            index.remove(self, fs, attribute.value().unwrap_or(&[]))?;
            removed += 1;
        }
        if removed == 0 {
            return Err(inode.damaged("a directory has a name of it that it does not have"));
        }
        touch(&mut index.inode, time, true);
        self.store_inode(fs, &mut index.inode)
    }

    /// Writes the times, sizes and attributes of a stored file to its entries in
    /// the directories.
    pub(super) fn update_entries<T: Disk>(&mut self, fs: &mut T, inode: &Inode) -> Result<()> {
        let information = self.information(inode);
        for attribute in inode.of_kind(kind::FILE_NAME) {
            let Some(key) = attribute.value() else {
                continue;
            };
            let parent = u64_at(key, 0).unwrap_or(0);
            let parent = self.load_reference(fs, parent)?;
            let mut index = self.open_index(parent, FILE_NAMES)?;
            let entry = index.get(self, fs, key)?;
            let entry = entry.ok_or_else(|| inode.damaged("its directory does not have it"))?;
            if entry_key(&entry).get(INFORMATION) == Some(&information) {
                continue;
            }
            let is_root = index.update(self, fs, key, |entry| {
                put(entry, 16 + INFORMATION.start, &information);
            })?;
            if is_root {
                self.store_inode(fs, &mut index.inode)?;
            }
        }
        Ok(())
    }

    /// The same for the file with a number, after a change of its content.
    pub(super) fn update_entries_of<T: Disk>(&mut self, fs: &mut T, number: u64) -> Result<()> {
        let inode = self.load_inode(fs, record_number(number))?;
        self.update_entries(fs, &inode)
    }
}
