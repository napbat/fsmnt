//! An open volume.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Spare, try_box_with, try_push, try_zeroed};

use crate::device::Devices;
use crate::io::ReadAt;
use crate::node::NodeCache;
use crate::recovery::Recovered;
use crate::{
    F2fsCheckpoint, F2fsDirEntry, F2fsError, F2fsInode, F2fsRecovery, F2fsSuperblock, Result,
};

/// The inode number of the root directory.
pub const F2FS_ROOT_INODE: u32 = 3;

/// Which state of a volume to show.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum F2fsView {
    /// The last checkpoint with the files that `fsync` wrote after it, as Linux
    /// shows the volume after a mount.
    #[default]
    Recovered,
    /// Only the last checkpoint.
    Checkpoint,
}

/// A read-only F2FS volume.
///
/// It does not change after it is open, so many threads can read it at the same
/// time. No lock is held during a read of the source.
pub struct F2fs<R> {
    pub(crate) devices: Devices<R>,
    superblock: F2fsSuperblock,
    superblock_copy: usize,
    checkpoint: F2fsCheckpoint,
    pub(crate) recovered: Recovered,
    scratch: Spare<Box<Scratch>>,
    pub(crate) keys: linux_fscrypt::FscryptKeystore,
}

/// Memory that one request after the other uses.
#[derive(Default)]
pub(crate) struct Scratch {
    pub(crate) nodes: NodeCache,
    /// The block of an inode.
    pub(crate) inode: Vec<u8>,
    /// Another block.
    pub(crate) block: Vec<u8>,
}

impl<R> core::fmt::Debug for F2fs<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("F2fs")
            .field("superblock", &self.superblock)
            .field("checkpoint", &self.checkpoint)
            .field("recovery", &self.recovered.summary)
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt> F2fs<R> {
    /// Opens a volume on one device.
    ///
    /// # Errors
    ///
    /// Returns an error if no superblock or no checkpoint is valid, if the root
    /// directory is damaged, if the source fails, or if an allocation fails.
    pub fn new(reader: R) -> Result<Self> {
        let mut readers = Vec::new();
        try_push(&mut readers, Some(reader))?;
        Self::from_devices(readers, F2fsView::default())
    }

    /// Opens a volume over several devices.
    ///
    /// The devices come in the order of [`F2fsSuperblock::devices`]. Only the first
    /// one has a superblock, so the parser cannot find the order itself. A device
    /// can be missing (`None`): only the reads of its blocks fail then.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new).
    pub fn from_devices(readers: Vec<Option<R>>, view: F2fsView) -> Result<Self> {
        let first = readers.first().and_then(Option::as_ref);
        let first = first.ok_or(F2fsError::MissingDevice { index: 0 })?;
        let (superblock, copy) = F2fsSuperblock::read(first)?;
        let mut volume = Self::without_recovery(readers, superblock, copy)?;
        if view == F2fsView::Recovered {
            volume.roll_forward()?;
        }
        volume.directory(F2FS_ROOT_INODE)?;
        Ok(volume)
    }

    /// Opens the last checkpoint, without a look at any file.
    pub(crate) fn without_recovery(
        readers: Vec<Option<R>>,
        superblock: F2fsSuperblock,
        superblock_copy: usize,
    ) -> Result<Self> {
        let devices = Devices::new(readers, &superblock)?;
        let checkpoint = F2fsCheckpoint::read(&devices, &superblock)?;
        Ok(Self {
            devices,
            superblock,
            superblock_copy,
            checkpoint,
            recovered: Recovered::default(),
            scratch: Spare::new(),
            keys: linux_fscrypt::FscryptKeystore::default(),
        })
    }

    /// Returns the superblock.
    #[must_use]
    pub const fn superblock(&self) -> &F2fsSuperblock {
        &self.superblock
    }

    /// Returns which of the two copies of the superblock is in use: 0 or 1. The
    /// second one is in use only if the first one is damaged.
    #[must_use]
    pub const fn superblock_copy(&self) -> usize {
        self.superblock_copy
    }

    /// Returns the checkpoint.
    #[must_use]
    pub const fn checkpoint(&self) -> &F2fsCheckpoint {
        &self.checkpoint
    }

    /// Returns what was newer than the checkpoint.
    #[must_use]
    pub const fn recovery(&self) -> F2fsRecovery {
        self.recovered.summary
    }

    /// Returns the source of the first device.
    #[must_use]
    pub fn reader(&self) -> Option<&R> {
        self.devices.first()
    }

    /// Closes the volume, and returns the sources that the caller gave.
    pub fn into_readers(self) -> impl Iterator<Item = R> {
        self.devices.into_readers()
    }

    /// Reads the metadata of a file.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode does not exist or is damaged, if the source
    /// fails, or if an allocation fails.
    pub fn inode(&self, number: u32) -> Result<F2fsInode> {
        self.with_inode(number, |inode, _| Ok(inode))
    }

    /// Calls `action` with an inode and the memory that has its block.
    pub(crate) fn with_inode<T>(
        &self,
        number: u32,
        action: impl FnOnce(F2fsInode, &mut Scratch) -> Result<T>,
    ) -> Result<T> {
        let mut scratch = match self.scratch.take() {
            Some(scratch) => scratch,
            None => try_box_with(Scratch::default)?,
        };
        let result = self.fill_scratch(&mut scratch).and_then(|()| {
            let Scratch { nodes, inode, .. } = &mut *scratch;
            let inode = self.read_inode(number, nodes.nat(), inode)?;
            action(inode, &mut scratch)
        });
        self.scratch.put(scratch);
        result
    }

    fn fill_scratch(&self, scratch: &mut Scratch) -> Result<()> {
        for buffer in [&mut scratch.inode, &mut scratch.block] {
            if buffer.is_empty() {
                *buffer = try_zeroed(self.superblock.block_bytes())?;
            }
        }
        Ok(())
    }

    /// Follows the names of a path from the root directory, and returns the inode
    /// number. It does not follow symbolic links.
    ///
    /// # Errors
    ///
    /// Returns [`F2fsError::NotFound`] if a name does not exist, or an error of
    /// [`lookup`](Self::lookup).
    pub fn resolve_path<'n>(&self, names: impl IntoIterator<Item = &'n [u8]>) -> Result<u32> {
        let mut inode = F2FS_ROOT_INODE;
        for name in names {
            inode = self.lookup(inode, name)?.inode();
        }
        Ok(inode)
    }

    /// Reads all names of a directory, without `.` and `..`.
    ///
    /// The names of an encrypted directory are in plaintext if its key is
    /// registered, and else in the form that Linux shows without the key.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode is not a directory or is damaged, if the source
    /// fails, or if an allocation fails.
    pub fn read_dir(&self, directory: u32) -> Result<Vec<F2fsDirEntry>> {
        let mut entries = Vec::new();
        self.for_each_entry(directory, |entry| {
            Ok(try_push(&mut entries, entry.to_owned()?)?)
        })?;
        Ok(entries)
    }
}
