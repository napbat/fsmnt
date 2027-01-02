//! Extended attributes, which OS/2 had and WSL uses for the owner of a file.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_zeroed;

use super::attribute::{Attribute, kind};
use super::bytes::{append, long, put, short, u32_at, wide};
use super::inode::Inode;
use super::volume::{Disk, Volume};
use super::{NtfsTarget, NtfsWriter};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};
use crate::structured_values::{NtfsEaEntries, NtfsEaEntry};
use crate::time::NtfsTime;
use crate::types::NtfsPosition;
use crate::usn_journal::UsnReason;

/// The bytes before the name of an attribute.
const HEADER: usize = 8;
/// The largest list of all attributes of a file.
const MAX_LIST: usize = 64 * 1024;
const MAX_NAME: usize = 254;

/// What must be true for a change of an extended attribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtfsEaCondition {
    /// The change always happens.
    Always,
    /// The file must not have the attribute.
    Missing,
    /// The file must have the attribute.
    Present,
}

/// A change of one extended attribute.
#[derive(Clone, Copy, Debug)]
pub struct NtfsEaChange<'a> {
    /// The name. NTFS stores it in upper case, and it ignores the case.
    pub name: &'a [u8],
    /// The new value, or `None` to remove the attribute.
    pub value: Option<&'a [u8]>,
    /// What must be true for the change.
    pub condition: NtfsEaCondition,
}

impl<'a> NtfsEaChange<'a> {
    /// Stores a value, also if the file has the attribute already.
    #[must_use]
    pub const fn set(name: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            name,
            value: Some(value),
            condition: NtfsEaCondition::Always,
        }
    }
}

fn check_name(name: &[u8]) -> Result<()> {
    let is_invalid = |byte: &u8| *byte < b' ' || br#""*+,/:;<=>?[\]|"#.contains(byte);
    if name.is_empty() || name.len() > MAX_NAME || name.iter().any(is_invalid) {
        return Err(NtfsError::InvalidName);
    }
    Ok(())
}

/// Adds an attribute to a list. Each one starts at a multiple of four bytes.
fn add(list: &mut Vec<u8>, flags: u8, name: &[u8], value: &[u8]) -> Result<()> {
    let length = (HEADER + name.len() + 1 + value.len()).next_multiple_of(4);
    if list.len() + length > MAX_LIST {
        return Err(NtfsError::FileTooLarge);
    }
    let mut entry = try_zeroed(length)?;
    put(&mut entry, 0, &long(length).to_le_bytes());
    entry[4] = flags;
    entry[5] = u8::try_from(name.len()).map_err(|_| NtfsError::InvalidName)?;
    put(&mut entry, 6, &short(value.len()).to_le_bytes());
    put(&mut entry, HEADER, name);
    entry[HEADER..HEADER + name.len()].make_ascii_uppercase();
    put(&mut entry, HEADER + name.len() + 1, value);
    append(list, &entry)
}

fn entries(list: &[u8]) -> impl Iterator<Item = Result<NtfsEaEntry<'_>>> {
    NtfsEaEntries::new(list, NtfsPosition::none())
}

/// Makes the list after a change, or `None` if its condition is not true.
fn changed(list: &[u8], change: &NtfsEaChange<'_>) -> Result<Option<Vec<u8>>> {
    let mut result = Vec::new();
    let mut is_present = false;
    for entry in entries(list) {
        let entry = entry?;
        if entry.name().eq_ignore_ascii_case(change.name) {
            is_present = true;
        } else {
            add(&mut result, entry.flags(), entry.name(), entry.value())?;
        }
    }
    let is_permitted = match change.condition {
        NtfsEaCondition::Always => true,
        NtfsEaCondition::Missing => !is_present,
        NtfsEaCondition::Present => is_present,
    };
    if !is_permitted {
        return Ok(None);
    }
    if let Some(value) = change.value {
        add(&mut result, 0, change.name, value)?;
    }
    Ok(Some(result))
}

/// Makes the content of `$EA_INFORMATION`.
fn information(list: &[u8]) -> Result<Vec<u8>> {
    let (mut packed, mut needed) = (0_usize, 0_u16);
    for entry in entries(list) {
        let entry = entry?;
        packed += 5 + entry.name().len() + entry.value().len();
        needed += u16::from(entry.is_need_ea());
    }
    let mut value = Vec::new();
    append(&mut value, &short(packed).to_le_bytes())?;
    append(&mut value, &needed.to_le_bytes())?;
    append(&mut value, &long(list.len()).to_le_bytes())?;
    Ok(value)
}

impl Volume {
    /// Changes the extended attributes of a file, which the caller stores. Returns whether
    /// all conditions were true. Otherwise, nothing changed.
    pub(super) fn change_extended<T: Disk>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
        changes: &[NtfsEaChange<'_>],
    ) -> Result<bool> {
        let mut list = match inode.find(kind::EA, &[]) {
            Some(stored) => {
                let mut list = self.load_value(fs, stored, wide(MAX_LIST))?;
                // The list can end before its attribute does.
                let used = inode
                    .value(kind::EA_INFORMATION)
                    .and_then(|value| u32_at(value, 4))
                    .and_then(|used| usize::try_from(used).ok());
                list.truncate(used.unwrap_or(list.len()));
                list
            }
            None => Vec::new(),
        };
        for change in changes {
            check_name(change.name)?;
            match changed(&list, change)? {
                Some(new) => list = new,
                None => return Ok(false),
            }
        }
        self.remove_attribute(inode, kind::EA, &[])?;
        self.remove_attribute(inode, kind::EA_INFORMATION, &[])?;
        if !list.is_empty() {
            let information = information(&list)?;
            let information = Attribute::resident(kind::EA_INFORMATION, Vec::new(), information);
            self.add_attribute(inode, information)?;
            let list = Attribute::resident(kind::EA, Vec::new(), list);
            self.add_attribute(inode, list)?;
        }
        Ok(true)
    }
}

impl NtfsWriter {
    /// Changes extended attributes of a file or directory: all of them, or none. Returns
    /// `false` if the condition of one is not true.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::InvalidName`] for a name that NTFS cannot store,
    /// [`NtfsError::FileTooLarge`] if all attributes need more than 64 KiB, and another error
    /// if the file does not exist or a write fails.
    pub fn change_extended_attributes<'t, T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        changes: &[NtfsEaChange<'_>],
        time: NtfsTime,
    ) -> Result<bool> {
        let file = file.into();
        self.change_file(fs, file, UsnReason::EA_CHANGE, time, |volume, fs, inode| {
            volume.change_extended(fs, inode, changes)
        })
    }
}

/// The attributes of a new file.
pub(super) fn new_changes<'a>(
    pairs: &[(&'a [u8], &'a [u8])],
    device: Option<&'a [u8]>,
) -> Result<Vec<NtfsEaChange<'a>>> {
    let mut changes = Vec::new();
    changes.try_reserve_exact(pairs.len() + 1)?;
    changes.extend(device.map(|device| NtfsEaChange::set(b"$LXDEV", device)));
    changes.extend(
        pairs
            .iter()
            .map(|(name, value)| NtfsEaChange::set(name, value)),
    );
    Ok(changes)
}
