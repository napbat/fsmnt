//! The write side of a Btrfs volume.
//!
//! [`BtrfsWriter`] changes files and directories of a subvolume. It owns the devices.
//!
//! - `device` finds the copies of a logical address on the devices.
//! - `layout` changes the bytes of one tree block.
//! - `table` is a hash table whose growth can fail.
//! - `state` has the newest trees in memory. An operation changes them, or goes back.
//! - `tree` finds, adds, changes and removes the items of a tree.
//! - `roots` reads and writes the roots of the trees.
//! - `refs` notes which extents get or lose users, and `extent` brings that to the
//!   extent tree.
//! - `space` allocates, and `free_space` keeps the free-space tree.
//! - `chunks` makes new chunks.
//! - `checksums` keeps the tree with the checksums of the data.
//! - `inode`, `directory`, `attributes` and `extents` change the items of files.
//! - `path` finds the file of a path.
//! - `file` has the open files, and reads them.
//! - `data` writes, cuts and extends files.
//! - `namespace` creates, removes and moves files and directories.
//! - `open` checks a volume, and reads what each operation needs.
//! - `snapshot` makes subvolumes and snapshots.
//! - `superblock` and `commit` end a transaction.
//!
//! # Locks
//!
//! Many threads can use one writer. A thread takes its locks in this order:
//!
//! 1. The data of an open file. Writes of whole sectors share it. A write that keeps a
//!    part of a sector and a change of the size have it alone.
//! 2. The present phase of the requests, which each request for data shares. See `space`.
//!    Who needs the space of old requests has the lock of their phase alone.
//! 3. The journal, for a commit.
//! 4. The metadata. A search shares it, and an operation has it alone. Nobody has it
//!    during I/O for the data of a file, or while a commit writes.
//!
//! A request can use the address of data without a lock: no space that it can have
//! found gets new data before it is done. See `space`.
//!
//! # Transactions
//!
//! An operation is in memory until the next commit. A commit writes all changes to space
//! that the last one does not use, and then the superblocks. So a crash leaves the
//! volume as it was at the end of a commit, and a checker finds no error.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;

use fsmnt_parser_core::memory::Spare;
use fsmnt_parser_core::open_files::OpenFiles;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};

use crate::io::{ReadAt, WriteAt};
use crate::item::valid_filesystem_tree_id;
use crate::volume::Parts;
use crate::{BtrfsError, BtrfsTimestamp, Result};

mod attributes;
mod checksums;
mod chunks;
mod commit;
mod data;
mod device;
mod directory;
mod extent;
mod extents;
mod file;
mod free_space;
mod inode;
mod layout;
mod namespace;
mod open;
mod path;
mod refs;
mod roots;
mod snapshot;
mod space;
mod state;
mod superblock;
mod table;
mod tree;

pub use attributes::BtrfsXattr;
pub use file::{BtrfsHandle, BtrfsListEntry};
pub use inode::{BtrfsAttributeChange, BtrfsCreate};

use device::Volume;
use extents::FileId;
use file::{Decoder, Node};
use space::Users;
use state::{Metadata, View};

/// The bytes of changed tree blocks that a transaction has at most before its commit.
const TRANSACTION_BYTES: usize = 32 << 20;
/// The bytes that one operation writes at most.
const WRITE_BYTES: u64 = 16 << 20;

/// Changes the files and directories of a Btrfs subvolume.
///
/// All methods take `&self`, so many threads can use one writer. A change is complete for
/// other threads when its method returns, and on the devices after [`flush`](Self::flush).
/// A crash leaves the state after one of the commits. The writer also commits when a
/// transaction is large, and when that makes space free. It has no timer, so a program
/// that wants a commit every few seconds calls `flush` for that.
///
/// While a `BtrfsWriter` exists, nothing else can write to the volume. Another reader can
/// see only the last commit, and only until the next one.
///
/// The writer does not enforce permissions.
///
/// # What it does not do
///
/// - It does not free chunks that are empty, and it does not change the profile of data.
/// - It does not keep the numbers of quotas. It marks them as old, as Linux expects.
/// - It writes new data without compression.
pub struct BtrfsWriter<R> {
    volume: Volume<R>,
    /// On the heap, because a move through the stack of a driver costs too much.
    metadata: Lock<Box<Metadata>>,
    /// The number of the last transaction on the devices. A commit has the lock.
    journal: Lock<u64>,
    /// Whether the transaction is so large that the next request commits it.
    must_commit: AtomicBool,
    /// The requests that use addresses of data.
    users: Users,
    files: OpenFiles<Node>,
    locks: Locks,
    decoders: Spare<Box<Decoder>>,
    /// The subvolume whose root is the root of all paths.
    subvolume: u64,
}

impl<R> core::fmt::Debug for BtrfsWriter<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BtrfsWriter")
            .field("geometry", &self.volume.geometry)
            .field("subvolume", &self.subvolume)
            .finish_non_exhaustive()
    }
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Opens the default subvolume of a volume for changes. `devices` has all devices of
    /// the volume, in any order. It writes nothing. `locks` makes the locks of the volume
    /// and of each open file.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Btrfs::from_devices`](crate::Btrfs::from_devices), and an error for a volume that the
    /// writer would damage:
    ///
    /// - [`BtrfsError::LogReplayRequired`] if the volume has a log tree. Mount it with
    ///   Linux one time, which brings the files of the log into the volume.
    /// - [`BtrfsError::UnsupportedIncompatFeatures`] and
    ///   [`BtrfsError::UnsupportedCompatRoFeatures`], for example for zoned devices, the
    ///   extent tree v2, the RAID stripe tree, the remap tree and simple quotas.
    /// - [`BtrfsError::UnsupportedChunkProfile`] for RAID5 and RAID6.
    /// - [`BtrfsError::DeviceCountMismatch`] if a device is missing.
    /// - [`BtrfsError::SeedDevice`] if a device is a seed device.
    /// - [`BtrfsError::NotWritable`] if the newest trees have damage, or if a system
    ///   found an error in the volume.
    pub fn new(devices: Vec<R>, locks: Locks) -> Result<Self> {
        Self::open_volume(devices, None, locks)
    }

    /// Opens the subvolume with the number `subvolume`, which can also be a snapshot. The
    /// number of the top level is 5. See [`new`](Self::new).
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::TreeRootNotFound`] if there is no such subvolume, and the
    /// errors of [`new`](Self::new).
    pub fn with_subvolume(devices: Vec<R>, subvolume: u64, locks: Locks) -> Result<Self> {
        Self::open_volume(devices, Some(subvolume), locks)
    }

    fn open_volume(devices: Vec<R>, subvolume: Option<u64>, locks: Locks) -> Result<Self> {
        let parts = open::open_checked(devices)?;
        Self::open_parts(parts, subvolume, locks)
    }

    #[inline(never)]
    fn open_parts(parts: Parts<R>, subvolume: Option<u64>, locks: Locks) -> Result<Self> {
        let writer = Self::from_parts(parts, subvolume, locks)?;
        writer.load()?;
        Ok(writer)
    }

    /// Reads what each operation needs.
    #[inline(never)]
    fn load(&self) -> Result<()> {
        {
            let mut metadata = self.metadata.lock();
            open::load_roots(&self.volume, &mut metadata, self.subvolume)?;
            open::load_groups(&self.volume, &mut metadata)?;
        }
        self.find_orphans()
    }

    #[inline(never)]
    fn from_parts(parts: Parts<R>, subvolume: Option<u64>, locks: Locks) -> Result<Self> {
        let subvolume = subvolume.unwrap_or(parts.default_tree_id);
        if !valid_filesystem_tree_id(subvolume) {
            return Err(BtrfsError::TreeRootNotFound { tree_id: subvolume });
        }
        let (volume, metadata) = open::open_state(parts)?;
        Ok(Self {
            journal: Lock::new(locks, LockRank::Journal, metadata.generation - 1)?,
            metadata: Lock::new(locks, LockRank::Metadata, metadata)?,
            volume,
            must_commit: AtomicBool::new(false),
            users: Users::new(locks)?,
            files: OpenFiles::new()?,
            locks,
            decoders: Spare::new(),
            subvolume,
        })
    }

    /// Adds the files without a name, which a crash left, to the files that
    /// [`finish`](Self::finish) frees.
    fn find_orphans(&self) -> Result<()> {
        /// The next open finds the rest.
        const MOST: usize = 1024;

        let metadata = self.metadata.share();
        let view = metadata.view(&self.volume);
        if view.root(self.subvolume)?.is_read_only {
            return Ok(());
        }
        let mut count = 0;
        view.visit_orphans(self.subvolume, &mut |file| {
            count += 1;
            if count <= MOST {
                self.node(&self.add_file(file)?)?.mark_removed();
            }
            Ok(())
        })
    }

    /// The number of the subvolume that the writer changes.
    #[must_use]
    pub const fn subvolume(&self) -> u64 {
        self.subvolume
    }

    /// The size of a tree block in bytes.
    #[must_use]
    pub fn node_size(&self) -> u32 {
        // At most 64 KiB.
        u32::try_from(self.volume.geometry.node_size).unwrap_or(u32::MAX)
    }

    /// The size of the smallest extent in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u32 {
        // At most 64 KiB.
        u32::try_from(self.volume.geometry.sector_size).unwrap_or(u32::MAX)
    }

    /// Returns the size and the free space of the volume in bytes, as a file can use them:
    /// with a profile that makes two copies, half of the space of the devices.
    ///
    /// The free space is an estimate, because nobody knows how many tree blocks the next
    /// files need.
    #[must_use]
    pub fn space(&self) -> BtrfsSpace {
        self.metadata.share().view(&self.volume).space()
    }

    /// Frees the removed files that no handle uses, and brings all changes to the devices.
    /// Call it at the end.
    ///
    /// Drop all handles before. Linux, and the next `finish` of a writer, free a removed
    /// file that still has one. `time` becomes the time of these changes.
    ///
    /// # Errors
    ///
    /// See [`flush`](Self::flush).
    pub fn finish(&self, time: BtrfsTimestamp) -> Result<()> {
        self.release_leftovers(time)?;
        self.flush()
    }

    /// Returns the devices. Call [`finish`](Self::finish) before, because the changes
    /// since the last commit go away.
    ///
    /// # Errors
    ///
    /// Returns an error if the system has no memory for the list.
    pub fn into_devices(self) -> Result<Vec<R>> {
        let mut devices = Vec::new();
        devices.try_reserve_exact(self.volume.devices.len())?;
        devices.extend(self.volume.devices.into_iter().map(|device| device.reader));
        Ok(devices)
    }
}

/// The space of a volume in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BtrfsSpace {
    /// The size of the volume.
    pub total: u64,
    /// The free space.
    pub free: u64,
}

/// Checks that a subvolume can change, and that it has the file.
fn check_writable(view: View<'_>, file: FileId) -> Result<()> {
    if view.root(file.tree)?.is_read_only {
        return Err(BtrfsError::ReadOnlySubvolume);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
