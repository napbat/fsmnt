//! Finds the inode of a path.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::io::{Read, Seek};

pub(super) const ROOT: u32 = 2;

/// Splits a path. `.` has no effect, and `..` removes the name before it.
fn components(path: &[u8]) -> Result<Vec<&[u8]>> {
    let mut names = Vec::new();
    for name in path.split(|&byte| byte == b'/') {
        match name {
            b"" | b"." => {}
            b".." => {
                names.pop();
            }
            name => try_push(&mut names, name)?,
        }
    }
    Ok(names)
}

/// A name and its directory.
pub(super) struct Target<'p> {
    /// The directories from the root. The last one has the name.
    pub(super) chain: Vec<u32>,
    pub(super) name: &'p [u8],
    /// The inode that has the name now.
    pub(super) inode: Option<u32>,
}

impl Target<'_> {
    pub(super) fn parent(&self) -> u32 {
        self.chain.last().copied().unwrap_or(ROOT)
    }

    pub(super) fn existing(&self) -> Result<u32> {
        self.inode.ok_or(ExtError::NotFound)
    }
}

/// Finds the inode of a path.
pub(super) fn find<T: Read + Seek>(ext: &Ext, fs: &mut T, path: &[u8]) -> Result<u32> {
    if components(path)?.is_empty() {
        return Ok(ROOT);
    }
    target(ext, fs, path)?.existing()
}

/// Finds the directory of a path, and its name there.
pub(super) fn target<'p, T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    path: &'p [u8],
) -> Result<Target<'p>> {
    let names = components(path)?;
    let (&name, parents) = names.split_last().ok_or(ExtError::InvalidName)?;
    if name.len() > 255 || name.contains(&0) {
        return Err(ExtError::InvalidName);
    }
    let mut chain = Vec::new();
    chain.try_reserve_exact(names.len())?;
    chain.push(ROOT);
    let mut directory = ROOT;
    for name in parents {
        directory = lookup(ext, fs, directory, name)?.ok_or(ExtError::NotFound)?;
        chain.push(directory);
    }
    let inode = lookup(ext, fs, directory, name)?;
    Ok(Target { chain, name, inode })
}

/// Finds the inode of a name.
fn lookup<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    directory: u32,
    name: &[u8],
) -> Result<Option<u32>> {
    if !ext.inode(fs, directory)?.is_directory() {
        return Err(ExtError::NotADirectory { inode: directory });
    }
    let number = match ext.directory_at(directory).lookup(fs, name) {
        Ok(entry) => entry.inode_number,
        Err(ExtError::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    // A damaged entry must not lead to an inode of the filesystem.
    let is_system = number < ext.first_inode()
        || number == ext.journal_inum()
        || ext.has_orphan_file() && number == ext.orphan_file_inum();
    if is_system || !ext.inode(fs, number)?.is_in_use() {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: directory,
            offset: 0,
        });
    }
    Ok(Some(number))
}
