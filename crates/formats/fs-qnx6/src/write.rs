//! The write side of a QNX6 volume.
//!
//! [`Qnx6Writer`] changes files and directories. A volume has two superblocks, and each
//! one leads to a complete snapshot. A change never writes to a block of the last
//! snapshot, so the source has a valid volume at each moment.
//!
//! - `space` knows the free blocks.
//! - `system` knows the two places of each block of the bitmap and the inode table.
//! - `blocks` holds changed metadata blocks until the next snapshot.
//! - `change` is one change of the metadata: all of it, or nothing.
//! - `tree` reads and changes the block tree of one object.
//! - `name` checks names, and stores the long ones.
//! - `directory` finds, adds and removes the slots of a directory.
//! - `file` reads and writes the data of open files.
//! - `namespace` creates, removes and moves files and directories.
//! - `commit` makes a snapshot.
//!
//! # Locks
//!
//! A request locks in this order: the writes of an open file, its blocks, the commit,
//! the metadata. It reads and writes the data of files without the lock of the
//! metadata. Each write goes to new blocks. Then the request has the blocks of the file
//! alone for a moment, to put the new ones into the place of the old ones. So no reader
//! uses a block that is free again.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_zeroed};
use fsmnt_parser_core::open_files::{FilesOwner, OpenFiles};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::Once;

use crate::inode::QNX6_INODE_SIZE;
use crate::io::{ReadAt, WriteAt};
use crate::superblock::{ByteOrder, QNX6_BOOT_AREA_SIZE, QNX6_DATA_AREA_OFFSET, SuperblockCopy};
use crate::tree::TreeDescriptor;
use crate::{
    QNX6_SUPERBLOCK_AREA_SIZE, QNX6_SUPERBLOCK_SIZE, Qnx6, Qnx6Error, Qnx6Superblock, Result,
};

mod blocks;
mod change;
mod commit;
mod directory;
mod file;
mod name;
mod namespace;
mod space;
mod system;
mod tree;

pub use file::{Qnx6Handle, Qnx6Object};
pub use namespace::{Qnx6AttributeChange, Qnx6NewObject, Qnx6Times};

use blocks::BlockMap;
use change::{Change, View};
use commit::Frozen;
use file::Node;
use space::Space;
use system::System;

/// The first change after this number of metadata blocks in memory makes a snapshot.
const MAX_BLOCKS: usize = 1024;

/// The version of the format that QNX 6.4 to 8.0 write.
const VERSION: u16 = 4;
/// The flag of a volume whose long names have a checksum.
const LONG_NAME_CHECKSUMS: u32 = 0x100;
/// A snapshot that QNX made while the volume was mounted. It has no other meaning.
const MOUNTED: u32 = 1;

/// The sizes of a volume.
#[derive(Clone, Copy, Debug)]
struct Geometry {
    order: ByteOrder,
    block_size: u32,
    blocks: u32,
    /// The blocks of the system area. The objects have the blocks after it.
    system: u32,
}

impl Geometry {
    const fn size(self) -> usize {
        self.block_size as usize
    }

    /// The pointers of an indirect block.
    const fn fan_out(self) -> u32 {
        self.block_size / 4
    }

    fn inodes_in_block(self) -> u32 {
        // 4 to 32.
        self.block_size >> QNX6_INODE_SIZE.ilog2()
    }

    fn offset(self, block: u32) -> u64 {
        QNX6_DATA_AREA_OFFSET + u64::from(block) * u64::from(self.block_size)
    }
}

/// Changes the files and directories of a QNX6 volume.
///
/// While a `Qnx6Writer` exists, nothing else can write to the volume. Another reader
/// sees the last snapshot, but only until the next one.
///
/// # Snapshots
///
/// A change is in memory, apart from the data of files, until a snapshot has it. A stop
/// of the system at any point leaves the last snapshot, with all files as they were.
/// The writer makes a snapshot:
///
/// - in [`flush`](Self::flush) and [`finish`](Self::finish),
/// - before a change, if 1024 blocks of metadata are in memory,
/// - if the volume is full, because that frees the blocks of the snapshot before.
///
/// QNX also makes one every ten seconds. The writer has no timer, so the program must
/// call `flush` for that.
///
/// # Space
///
/// A write goes to new blocks, also if the file has blocks for it already. So the
/// writer leaves the reserve that the superblock states, and at least a few blocks.
///
/// The writer fills each hole with zeros, because QNX before 7.1 does not know files
/// with holes. It can read holes that are there.
///
/// # What checked the result
///
/// The Linux driver, which only reads, and the tests of this crate. No QNX system did.
///
/// # Many requests at the same time
///
/// - Reads and writes of files run at the same time.
/// - Writes to the same file run one after the other.
/// - Requests wait for each other for changes of the metadata, which are in memory.
pub struct Qnx6Writer<S> {
    source: S,
    geometry: Geometry,
    metadata: Lock<Metadata>,
    /// The number of the last change that is on the source. A commit has the lock.
    journal: Lock<u64>,
    /// Recognizes the handles without the lock.
    owner: FilesOwner,
}

impl<S> core::fmt::Debug for Qnx6Writer<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Qnx6Writer")
            .field("geometry", &self.geometry)
            .finish_non_exhaustive()
    }
}

/// The next snapshot, which one request changes at a time.
struct Metadata {
    geometry: Geometry,
    inode_count: u32,
    /// How many blocks only a change that frees space can take.
    reserve: u32,
    has_checksums: bool,
    /// The superblock of the last snapshot, without the flag for a mount.
    superblock: Vec<u8>,
    serial: u64,
    copy: SuperblockCopy,
    space: Space,
    system: System,
    /// Changed blocks that are only in memory.
    blocks: BlockMap,
    /// The same for the inode table, by their index in it.
    inodes: BlockMap,
    frozen: Option<Shared<Once<Frozen>>>,
    long_names: TreeDescriptor,
    next_long_name: u32,
    free_inodes: u32,
    next_inode: u32,
    /// The latest time of a change.
    time: u32,
    /// The number of the last change.
    changes: u64,
    files: OpenFiles<Node>,
    locks: Locks,
}

impl<S: WriteAt> Qnx6Writer<S> {
    /// Opens the volume for changes. It reads the bitmap, which stays in memory, and
    /// writes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Qnx6::new`], [`Qnx6Error::DamagedSuperblock`] if only one
    /// superblock is valid, [`Qnx6Error::NotWritable`] if the volume has a version, a
    /// flag or a layout that the writer does not know, and an error if `locks` gives no
    /// lock.
    pub fn new(source: S, locks: Locks) -> Result<Self> {
        let metadata = Metadata::open(&source, locks)?;
        Ok(Self {
            geometry: metadata.geometry,
            owner: metadata.files.owner(),
            journal: Lock::new(locks, LockRank::Journal, 0)?,
            metadata: Lock::new(locks, LockRank::Metadata, metadata)?,
            source,
        })
    }

    /// Replaces a damaged superblock with a copy of the other one, and returns the one
    /// that was damaged. It does nothing if both are valid.
    ///
    /// The volume then has the snapshot of the valid superblock. If that one is the
    /// older snapshot, the changes after it are lost, and some of its blocks can have
    /// new content. So look at the files after a repair.
    ///
    /// # Errors
    ///
    /// Returns an error if no superblock is valid, [`Qnx6Error::NotWritable`] if the
    /// writer does not know the volume, and an error if the source fails.
    pub fn repair_superblock(source: &S) -> Result<Option<SuperblockCopy>> {
        let volume = Qnx6::new(source)?;
        let primary = QNX6_BOOT_AREA_SIZE;
        let secondary = volume.secondary_superblock_offset();
        let (damaged, from, to) = match (volume.primary_copy_valid(), volume.secondary_copy_valid())
        {
            (true, false) => (SuperblockCopy::Secondary, primary, secondary),
            (false, true) => (SuperblockCopy::Primary, secondary, primary),
            _ => return Ok(None),
        };
        check_layout(&volume, &read_superblock(&volume)?)?;
        let mut bytes = try_zeroed(QNX6_SUPERBLOCK_SIZE)?;
        source.read_exact_at(from, &mut bytes)?;
        source.write_all_at(to, &bytes)?;
        source.flush()?;
        Ok(Some(damaged))
    }

    /// The source of the volume. It has the last snapshot.
    #[must_use]
    pub const fn source(&self) -> &S {
        &self.source
    }

    /// The size of a block in bytes.
    #[must_use]
    pub const fn block_size(&self) -> u32 {
        self.geometry.block_size
    }

    /// Returns the number of blocks that new files can have.
    ///
    /// This includes the blocks that the next snapshot frees.
    #[must_use]
    pub fn free_blocks(&self) -> u32 {
        let metadata = self.metadata.share();
        (self.geometry.blocks - metadata.space.occupied()).saturating_sub(metadata.reserve)
    }

    /// Returns the number of inodes that new objects can have.
    #[must_use]
    pub fn free_inodes(&self) -> u32 {
        self.metadata.share().free_inodes
    }

    /// Ends the changes with a last snapshot.
    ///
    /// # Errors
    ///
    /// See [`flush`](Self::flush).
    pub fn finish(&mut self) -> Result<()> {
        self.flush()
    }

    /// Calls `read` while no metadata changes.
    fn view<R>(&self, read: impl FnOnce(&View<'_, S>) -> Result<R>) -> Result<R> {
        let metadata = &*self.metadata.share();
        read(&View {
            metadata,
            source: &self.source,
        })
    }

    /// Runs one change. If the volume is full, a snapshot frees blocks, and the change
    /// runs a second time.
    fn change<R>(
        &self,
        time: u32,
        mut change: impl FnMut(&mut Change<'_, S>) -> Result<R>,
    ) -> Result<R> {
        let is_full = {
            let metadata = self.metadata.share();
            metadata.blocks.len() + metadata.inodes.len() >= MAX_BLOCKS
        };
        if is_full {
            self.flush()?;
        }
        match self.metadata.lock().change(&self.source, time, &mut change) {
            Err(Qnx6Error::DiskFull) => {}
            result => return result,
        }
        self.flush()?;
        self.metadata.lock().change(&self.source, time, &mut change)
    }
}

impl Metadata {
    fn open<S: WriteAt>(source: &S, locks: Locks) -> Result<Self> {
        let volume = Qnx6::new(source)?;
        for (is_valid, copy) in [
            (volume.primary_copy_valid(), SuperblockCopy::Primary),
            (volume.secondary_copy_valid(), SuperblockCopy::Secondary),
        ] {
            if !is_valid {
                return Err(Qnx6Error::DamagedSuperblock(copy));
            }
        }
        let superblock = volume.superblock();
        let bytes = read_superblock(&volume)?;
        check_layout(&volume, &bytes)?;

        let mut system = System::measure(superblock)?;
        let geometry = Geometry {
            order: superblock.byte_order(),
            block_size: superblock.block_size(),
            blocks: superblock.num_blocks(),
            system: system.size(),
        };
        system.load(source, geometry, superblock)?;
        let space = Space::new(read_bitmap(source, geometry, &system)?, geometry.blocks)?;
        if (0..geometry.system).any(|block| !space.has_owner(block)) {
            return Err(Qnx6Error::NotWritable {
                reason: "a system block is free in its bitmap",
            });
        }
        let percent = u64::from(superblock.version_minor());
        let reserve = u64::from(geometry.blocks) * percent / 100;
        let reserve = u32::try_from(reserve).unwrap_or(geometry.blocks);
        Ok(Self {
            geometry,
            inode_count: superblock.num_inodes(),
            reserve: reserve.max(32.min(geometry.blocks / 16)),
            has_checksums: superblock.flags() & LONG_NAME_CHECKSUMS != 0,
            superblock: bytes,
            serial: superblock.serial(),
            copy: volume.active_copy(),
            space,
            system,
            blocks: BlockMap::new(),
            inodes: BlockMap::new(),
            frozen: None,
            long_names: *superblock.long_name_root().tree(),
            next_long_name: 0,
            free_inodes: superblock.free_inodes(),
            // QNX keeps the inode 2 for its boot directory.
            next_inode: 3,
            time: superblock.accessed_time(),
            changes: 0,
            files: OpenFiles::new()?,
            locks,
        })
    }

    fn frozen(&self) -> Option<&Frozen> {
        self.frozen.as_ref()?.get()
    }

    fn block_in_memory(&self, number: u32) -> Option<&[u8]> {
        let changed = self.blocks.get(number);
        changed.or_else(|| self.frozen()?.blocks.get(number))
    }

    fn inodes_in_memory(&self, index: u32) -> (u32, Option<&[u8]>) {
        let place = self.system.place(self.system.inodes.leaf(index));
        let changed = self.inodes.get(index);
        let bytes = changed.or_else(|| self.frozen()?.system.get(place));
        (place, bytes)
    }

    /// Drops the changed blocks that have no owner any more.
    fn forget_free_blocks(&mut self) {
        let space = &self.space;
        self.blocks.retain(|block| space.has_owner(block));
    }

    fn change<S: ReadAt, R>(
        &mut self,
        source: &S,
        time: u32,
        run: &mut impl FnMut(&mut Change<'_, S>) -> Result<R>,
    ) -> Result<R> {
        self.free_removed(source);
        let mut change = Change::new(self, source);
        let result = run(&mut change)?;
        change.finish()?;
        self.time = self.time.max(time);
        Ok(result)
    }
}

fn read_superblock<S: ReadAt>(volume: &Qnx6<S>) -> Result<Vec<u8>> {
    let offset = match volume.active_copy() {
        SuperblockCopy::Primary => QNX6_BOOT_AREA_SIZE,
        SuperblockCopy::Secondary => volume.secondary_superblock_offset(),
    };
    let mut bytes = try_zeroed(QNX6_SUPERBLOCK_SIZE)?;
    volume.reader().read_exact_at(offset, &mut bytes)?;
    let flags = volume.superblock().flags() & !MOUNTED;
    let order = volume.superblock().byte_order();
    order.write_u32(&mut bytes, 24, flags);
    Ok(bytes)
}

/// Refuses a volume with something that the writer does not know.
fn check_layout<S: ReadAt>(volume: &Qnx6<S>, bytes: &[u8]) -> Result<()> {
    let refuse = |reason| Err(Qnx6Error::NotWritable { reason });
    let superblock: &Qnx6Superblock = volume.superblock();
    if superblock.version_major() != VERSION {
        return refuse("it has an unknown version");
    }
    if superblock.flags() & !(LONG_NAME_CHECKSUMS | MOUNTED) != 0 {
        return refuse("it has an unknown flag");
    }
    if superblock.version_minor() > 100 || superblock.allocation_group() > 64 {
        return refuse("its reserve or its allocation groups are out of range");
    }
    let is_empty = superblock.unknown_root().size() == 0;
    if !is_empty || bytes[392..].iter().any(|&byte| byte != 0) {
        return refuse("its superblock has an unknown extension");
    }
    // QNX looks for the second superblock in the last whole 4 KiB.
    let end = volume.source_length() / QNX6_SUPERBLOCK_AREA_SIZE * QNX6_SUPERBLOCK_AREA_SIZE;
    if end.checked_sub(QNX6_SUPERBLOCK_AREA_SIZE) != Some(volume.secondary_superblock_offset()) {
        return refuse("its second superblock is not at the end of the source");
    }
    Ok(())
}

fn read_bitmap(source: &impl ReadAt, geometry: Geometry, system: &System) -> Result<Vec<u64>> {
    let leaves = system.bitmap.leaves();
    let mut words = Vec::new();
    words.try_reserve_exact(leaves as usize * geometry.size() / 8)?;
    let mut bytes = try_zeroed(geometry.size())?;
    for leaf in 0..leaves {
        let place = system.place(system.bitmap.leaf(leaf));
        source.read_exact_at(geometry.offset(place), &mut bytes)?;
        let (chunks, _) = bytes.as_chunks::<8>();
        words.extend(chunks.iter().map(|chunk| u64::from_le_bytes(*chunk)));
    }
    Ok(words)
}
