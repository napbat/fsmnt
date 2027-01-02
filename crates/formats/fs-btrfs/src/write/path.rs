//! Finds the file of a path.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use super::directory::{Entry, check_name};
use super::extents::FileId;
use super::inode::check_directory;
use super::state::View;
use crate::item::FIRST_FREE_OBJECT_ID;
use crate::{BtrfsError, Result};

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
    pub(super) chain: Vec<FileId>,
    pub(super) parent: FileId,
    pub(super) name: &'p [u8],
    /// What has the name now.
    pub(super) entry: Option<Entry>,
}

impl Target<'_> {
    pub(super) fn existing(&self) -> Result<Entry> {
        self.entry.ok_or(BtrfsError::NotFound)
    }
}

/// The root directory of a subvolume.
pub(super) const fn root_of(tree: u64) -> FileId {
    FileId {
        tree,
        inode: FIRST_FREE_OBJECT_ID,
    }
}

impl View<'_> {
    /// Finds the file of a path in a subvolume.
    pub(super) fn find(self, subvolume: u64, path: &[u8]) -> Result<FileId> {
        if components(path)?.is_empty() {
            return Ok(root_of(subvolume));
        }
        Ok(self.target(subvolume, path)?.existing()?.file)
    }

    /// Finds the directory of a path, and its name there.
    pub(super) fn target<'p>(self, subvolume: u64, path: &'p [u8]) -> Result<Target<'p>> {
        let names = components(path)?;
        let (&name, parents) = names.split_last().ok_or(BtrfsError::InvalidName)?;
        check_name(name)?;
        let mut chain = Vec::new();
        chain.try_reserve_exact(names.len())?;
        let mut parent = root_of(subvolume);
        chain.push(parent);
        for name in parents {
            check_directory(&self.inode(parent)?)?;
            let entry = self.lookup(parent, name)?.ok_or(BtrfsError::NotFound)?;
            parent = entry.file;
            chain.push(parent);
        }
        check_directory(&self.inode(parent)?)?;
        let entry = self.lookup(parent, name)?;
        Ok(Target {
            chain,
            parent,
            name,
            entry,
        })
    }
}
