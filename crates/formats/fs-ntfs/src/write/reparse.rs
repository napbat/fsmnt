//! Symbolic links and junctions, and the indexes of `$Extend` that name files.

use alloc::vec::Vec;

use super::attribute::kind;
use super::bytes::{append, short, u32_at};
use super::index::data_entry;
use super::inode::Inode;
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};

const REPARSE_POINTS: &[u8] = b"$\0R\0";
const OBJECT_IDS: &[u8] = b"$\0O\0";

const SYMBOLIC_LINK: u32 = 0xA000_000C;
const JUNCTION: u32 = 0xA000_0003;
const WSL_LINK: u32 = 0xA000_001D;
/// The special files of WSL.
pub(super) const SOCKET: u32 = 0x8000_0023;
pub(super) const PIPE: u32 = 0x8000_0024;
pub(super) const CHAR_DEVICE: u32 = 0x8000_0025;
pub(super) const BLOCK_DEVICE: u32 = 0x8000_0026;
/// The largest value that Windows accepts.
const MAX_VALUE: usize = 16 * 1024;

fn encode(parts: &[&str], ends_with_zero: bool) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    for unit in parts.iter().flat_map(|part| part.encode_utf16()) {
        // A Windows program only knows one separator.
        let unit = if unit == u16::from(b'/') {
            u16::from(b'\\')
        } else {
            unit
        };
        append(&mut result, &unit.to_le_bytes())?;
    }
    if ends_with_zero {
        append(&mut result, &[0; 2])?;
    }
    Ok(result)
}

/// Returns the start of the path for the kernel of Windows, and the rest of
/// `target`, if it starts at a drive or at a server.
fn absolute(target: &str) -> Option<(&'static str, &str)> {
    let is_separator = |character: char| matches!(character, '/' | '\\');
    if let Some(rest) = target.strip_prefix(is_separator)
        && let Some(server) = rest.strip_prefix(is_separator)
    {
        return Some(("\\??\\UNC\\", server));
    }
    let bytes = target.as_bytes();
    let has_drive =
        bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    has_drive.then_some(("\\??\\", target))
}

/// Makes the value of `$REPARSE_POINT` for a link.
fn link_value(
    tag: u32,
    flags: Option<u32>,
    real: &[u8],
    shown: &[u8],
    zero: usize,
) -> Result<Vec<u8>> {
    let header = 8 + if flags.is_some() { 4 } else { 0 };
    let length = header + real.len() + shown.len();
    if real.len() <= zero || shown.len() <= zero || length + 8 > MAX_VALUE {
        return Err(NtfsError::InvalidName);
    }
    let mut value = Vec::new();
    append(&mut value, &tag.to_le_bytes())?;
    let lengths = [
        length,
        0,
        0,
        real.len() - zero,
        real.len(),
        shown.len() - zero,
    ];
    for length in lengths {
        append(&mut value, &short(length).to_le_bytes())?;
    }
    if let Some(flags) = flags {
        append(&mut value, &flags.to_le_bytes())?;
    }
    append(&mut value, real)?;
    append(&mut value, shown)?;
    Ok(value)
}

/// Makes a symbolic link to `target`, which is relative or starts at a drive.
pub(super) fn symbolic_link(target: &str) -> Result<Vec<u8>> {
    const RELATIVE: u32 = 1;

    let shown = encode(&[target], false)?;
    match absolute(target) {
        Some((prefix, rest)) => {
            let real = encode(&[prefix, rest], false)?;
            link_value(SYMBOLIC_LINK, Some(0), &real, &shown, 0)
        }
        None => link_value(SYMBOLIC_LINK, Some(RELATIVE), &shown, &shown, 0),
    }
}

/// Makes a junction to the directory `target`, which must start at a drive.
pub(super) fn junction(target: &str) -> Result<Vec<u8>> {
    let (prefix, rest) = absolute(target).ok_or(NtfsError::InvalidName)?;
    let real = encode(&[prefix, rest], true)?;
    link_value(JUNCTION, None, &real, &encode(&[target], true)?, 2)
}

/// Makes a link of WSL, which keeps the bytes of `target`.
pub(super) fn wsl_link(target: &[u8]) -> Result<Vec<u8>> {
    const VERSION: u32 = 2;

    if target.is_empty() || target.len() + 12 > MAX_VALUE {
        return Err(NtfsError::InvalidName);
    }
    let mut value = tagged(WSL_LINK, 4 + target.len())?;
    append(&mut value, &VERSION.to_le_bytes())?;
    append(&mut value, target)?;
    Ok(value)
}

/// Makes the start of a value whose data has `length` bytes.
pub(super) fn tagged(tag: u32, length: usize) -> Result<Vec<u8>> {
    let mut value = Vec::new();
    append(&mut value, &tag.to_le_bytes())?;
    append(&mut value, &short(length).to_le_bytes())?;
    append(&mut value, &[0; 2])?;
    Ok(value)
}

/// Whether a file or directory only leads to another path.
pub(super) fn is_link(inode: &Inode) -> bool {
    let tag = inode
        .value(kind::REPARSE_POINT)
        .and_then(|value| u32_at(value, 0));
    matches!(tag, Some(SYMBOLIC_LINK | JUNCTION | WSL_LINK))
}

/// The key of a file in the index of the reparse points.
fn reparse_key(tag: u32, reference: u64) -> [u8; 12] {
    let mut key = [0; 12];
    key[..4].copy_from_slice(&tag.to_le_bytes());
    key[4..].copy_from_slice(&reference.to_le_bytes());
    key
}

impl Volume {
    /// Adds a file with a reparse point to the index of all such files.
    pub(super) fn add_reparse_point<T: Disk>(
        &mut self,
        fs: &mut T,
        value: &[u8],
        reference: u64,
    ) -> Result<()> {
        let Some(number) = self.services.reparse_points else {
            return Err(NtfsError::NotWritable {
                reason: "it has no index of the reparse points",
            });
        };
        let key = reparse_key(u32_at(value, 0).unwrap_or(0), reference);
        let mut index = self.open_index(self.load_inode(fs, number)?, REPARSE_POINTS)?;
        index.insert(self, fs, &data_entry(&key, &[], &[0; 4])?)?;
        self.store_inode(fs, &mut index.inode)
    }

    /// Removes a file from the indexes of the object identifiers and of the
    /// reparse points.
    pub(super) fn forget_file<T: Disk>(&mut self, fs: &mut T, inode: &Inode) -> Result<()> {
        let tag = inode
            .value(kind::REPARSE_POINT)
            .and_then(|value| u32_at(value, 0));
        let tag = match (tag, inode.find(kind::REPARSE_POINT, &[])) {
            (None, Some(point)) => {
                let mut tag = [0; 4];
                self.read_value(fs, point, 0, &mut tag)?;
                Some(u32::from_le_bytes(tag))
            }
            (tag, _) => tag,
        };
        if let (Some(tag), Some(number)) = (tag, self.services.reparse_points) {
            let key = reparse_key(tag, inode.reference());
            self.remove_key(fs, number, REPARSE_POINTS, &key)?;
        }
        let id = inode
            .value(kind::OBJECT_ID)
            .and_then(|value| value.get(..16));
        if let (Some(id), Some(number)) = (id, self.services.object_ids) {
            self.remove_key(fs, number, OBJECT_IDS, id)?;
        }
        Ok(())
    }

    fn remove_key<T: Disk>(
        &mut self,
        fs: &mut T,
        number: u64,
        name: &'static [u8],
        key: &[u8],
    ) -> Result<()> {
        let mut index = self.open_index(self.load_inode(fs, number)?, name)?;
        if index.get(self, fs, key)?.is_none() {
            return Ok(());
        }
        index.remove(self, fs, key)?;
        self.store_inode(fs, &mut index.inode)
    }
}
