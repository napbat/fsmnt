//! The write side of an ext2, ext3 or ext4 volume.
//!
//! [`ExtWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `metadata` is the state that all requests share.
//! - `attribute` changes extended attributes and access control lists.
//! - `change` is one operation: its changes of the metadata.
//! - `commit` runs operations, and brings them to the disk.
//! - `journal` writes transactions to the jbd2 journal.
//! - `inode` makes inodes, and changes their times, sizes and block counts.
//! - `inline` moves data out of an inode.
//! - `directory` finds, adds, changes and removes directory entries.
//! - `file` has the open files, and reads them.
//! - `data` writes, cuts and extends files.
//! - `path` finds the inode of a path.
//! - `tree` creates, removes and moves files and directories.
//! - `recover` replays the journal and the list of orphans.
//!
//! The metadata goes through `orphan::mutator`, which the replay uses too.
//!
//! # Locks
//!
//! Many threads can use one writer. A thread takes its locks in this order:
//!
//! 1. The data of an open file. A read and a write share it. A change that
//!    frees blocks of the file or moves its data has it alone.
//! 2. The growth of an open file, for a write that needs new blocks.
//! 3. The journal, for a commit.
//! 4. The metadata. A search shares it, and a change has it alone. Nobody has it
//!    during I/O for the data of a file, or while a commit writes.
//!
//! A write that needs blocks reserves them, writes its data, and then gives them
//! to the file in one change. No other request gets a reserved block.
//!
//! # Order of the writes
//!
//! On a volume with a journal, an operation changes the metadata in memory. The
//! operations since the last commit go to the disk as one transaction: at
//! [`ExtWriter::sync`], when it is large, or when its freed blocks are
//! necessary. The data of files goes to its place first, as in the `ordered`
//! mode of Linux. A transaction goes to its places at once, and the journal
//! keeps it until the log is full. So a crash leaves the state after one of the
//! operations, and all operations before the last `sync` are in it. Two kinds of
//! operations can have more than one part: a write of many megabytes, and a
//! removal of many blocks. The first one leaves a shorter write. The second one
//! uses the list of orphans, which a recovery completes.
//!
//! On a volume without a journal, new blocks and inodes are in use before
//! anything refers to them, and old ones are in use until nothing refers to
//! them. A crash can leave blocks and inodes that no name leads to, and a moved
//! file or directory with both names. The state in the superblock tells a checker
//! to repair this. An indexed directory
//! cannot get a new leaf in this order. So such a directory loses its index
//! when a leaf is full, and goes on without one.

use alloc::boxed::Box;
use core::sync::atomic::AtomicBool;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{try_box, try_zeroed};
use fsmnt_parser_core::open_files::OpenFiles;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};

use crate::block_group::SystemBlocks;
use crate::checksum::{ChecksumState, compute_superblock_csum, verify_group_descriptor_crc16};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::feature_flags::{CompatFeatures, IncompatFeatures, RoCompatFeatures};
use crate::io::{Read, Seek, SeekFrom, Write};
use crate::time::ExtTimestamp;

mod attribute;
mod change;
mod commit;
mod data;
mod directory;
mod file;
mod inline;
mod inode;
mod journal;
mod metadata;
mod path;
mod recover;
mod tree;

pub use attribute::ExtXattrWrite;
pub use file::{ExtHandle, ExtView};
pub use recover::ExtRecovery;
pub use tree::{ExtAttributeChange, ExtCreate, ExtSpecialFile};

use file::Node;
use journal::Log;
use metadata::Metadata;

/// Offsets in the superblock.
mod superblock {
    pub(super) const FREE_BLOCKS: usize = 0x0C;
    pub(super) const FREE_INODES: usize = 0x10;
    pub(super) const STATE: usize = 0x3A;
    pub(super) const CREATOR_OS: usize = 0x48;
    pub(super) const COMPAT: usize = 0x5C;
    pub(super) const INCOMPAT: usize = 0x60;
    pub(super) const RO_COMPAT: usize = 0x64;
    pub(super) const LABEL: core::ops::Range<usize> = 0x78..0x88;
    pub(super) const JOURNAL_DEVICE: usize = 0xE4;
    pub(super) const LAST_ORPHAN: usize = 0xE8;
    pub(super) const FREE_BLOCKS_HIGH: usize = 0x158;
    pub(super) const CHECKSUM: usize = 0x3FC;
    pub(super) const SIZE: usize = 0x400;
}

/// The volume was closed.
const STATE_VALID: u16 = 0x0001;
/// The kernel found an error.
const STATE_ERROR: u16 = 0x0002;

/// The number of logical blocks that one transaction frees at most.
const CUT_BLOCKS: u32 = 1 << 16;
/// The number of blocks that a transaction has at most before its commit. It
/// limits the memory.
const TRANSACTION_BLOCKS: usize = 4096;
/// The number of bytes that one transaction writes at most.
const WRITE_BYTES: usize = 16 << 20;

/// Changes the files and directories of an ext2, ext3 or ext4 volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// All methods take `&self`, so many threads can use one writer, each with its own
/// cursor on the source. A change is complete for other threads when its method
/// returns, and on the disk after [`sync`](Self::sync).
///
/// While an `ExtWriter` exists, nothing else can write to the volume. Another
/// reader sees only what is on the disk, and the superblock states that the
/// volume needs a recovery until [`flush`](Self::flush).
///
/// The writer does not enforce permissions, and it can use the blocks that the
/// superblock reserves for the administrator.
#[derive(Debug)]
pub struct ExtWriter {
    /// The layout of the volume. Its counts are from the time of the open.
    /// It is on the heap, because it is large for the stack of a kernel.
    ext: Box<Ext>,
    system: SystemBlocks,
    metadata: Lock<Metadata>,
    log: Option<Lock<Log>>,
    files: OpenFiles<Node>,
    locks: Locks,
    was_dirty: bool,
    recovery: Option<ExtRecovery>,
    /// New blocks of files have data that no flush followed. The metadata that leads to
    /// them must wait for one.
    has_new_data: AtomicBool,
}

impl ExtWriter {
    /// Opens the volume for changes. It writes nothing. `locks` makes the locks
    /// of the volume and of each open file.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Ext::new`]:
    ///
    /// - [`ExtError::NeedsRecovery`] or [`ExtError::OrphanRecoveryRequired`] if
    ///   the volume needs [`recover`](Self::recover) first.
    /// - [`ExtError::UnsupportedIncompatFeature`] or
    ///   [`ExtError::UnsupportedRoCompatFeature`] for features that this writer
    ///   would damage, for example `bigalloc`, `quota` and `mmp`.
    /// - [`ExtError::UnsupportedJournalDevice`] for an external journal.
    /// - [`ExtError::NotWritable`] if the superblock has recorded errors or if
    ///   the layout is not safe to change.
    pub fn new<T: Read + Write + Seek>(fs: &mut T, locks: Locks) -> Result<Self> {
        let ext = open_layout(fs, Ext::new)?;
        let mut writer = Self::open_recovered(ext, fs, locks)?;
        if writer
            .metadata
            .get_mut()
            .superblock_u32(superblock::LAST_ORPHAN)
            != 0
        {
            return Err(ExtError::OrphanRecoveryRequired);
        }
        Ok(writer)
    }

    /// Opens a volume that can still have orphans.
    fn open_recovered<T: Read + Write + Seek>(
        ext: Box<Ext>,
        fs: &mut T,
        locks: Locks,
    ) -> Result<Self> {
        check_features(&ext)?;
        let (host, offset) = ext.superblock_host();
        let mut block = try_zeroed(ext.block_size() as usize)?;
        read_at(fs, host * u64::from(ext.block_size()), &mut block)?;
        let bytes = &block[offset..offset + superblock::SIZE];
        check_state(&ext, bytes)?;
        check_layout(&ext, fs)?;
        let was_dirty = le_u16(bytes, superblock::STATE) & STATE_VALID == 0;
        let log = Log::open(&ext, fs)?;
        let system = SystemBlocks::new(&ext, log.iter().flat_map(Log::blocks))?;
        let shape = log.as_ref().map(Log::shape);
        let metadata = Metadata::new(&ext, block.into_boxed_slice(), shape)?;
        let log = log
            .map(|log| Lock::new(locks, LockRank::Journal, log))
            .transpose()?;
        Ok(Self {
            ext,
            system,
            metadata: Lock::new(locks, LockRank::Metadata, metadata)?,
            log,
            files: OpenFiles::new()?,
            locks,
            was_dirty,
            recovery: None,
            has_new_data: AtomicBool::new(false),
        })
    }

    /// The layout of the volume. It does not have the free counts after a
    /// change, and the source does not have all changes before a
    /// [`sync`](Self::sync). So use the methods of the writer to read.
    #[must_use]
    pub fn ext(&self) -> &Ext {
        &self.ext
    }

    /// The layout of the volume, to add keys for encrypted files.
    #[must_use]
    pub fn ext_mut(&mut self) -> &mut Ext {
        &mut self.ext
    }

    /// What [`recover`](Self::recover) did. `None` if the volume was clean.
    #[must_use]
    pub const fn recovery(&self) -> Option<&ExtRecovery> {
        self.recovery.as_ref()
    }

    /// Returns the label of the volume. The bytes after its end are zeros.
    #[must_use]
    pub fn label(&self) -> [u8; 16] {
        let metadata = self.metadata.share();
        let (_, superblock) = metadata.superblock();
        let mut label = [0; 16];
        label.copy_from_slice(&superblock[superblock::LABEL]);
        label
    }

    /// Changes the label of the volume. An empty one removes it.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::InvalidName`] if the label has more than 16 bytes or a
    /// zero byte, and an error if a write fails.
    pub fn set_label<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        label: &[u8],
        time: ExtTimestamp,
    ) -> Result<()> {
        if label.len() > superblock::LABEL.len() || label.contains(&0) {
            return Err(ExtError::InvalidName);
        }
        let set = |change: &mut change::Change<'_>, _: &mut metadata::View<'_, '_, T>| {
            change.edit_superblock(|bytes| {
                bytes[superblock::LABEL].fill(0);
                bytes[superblock::LABEL][..label.len()].copy_from_slice(label);
            })
        };
        self.run(fs, time, set, |(), _| {})
    }

    /// Whether the last writer did not close a volume without a journal, so it
    /// can have errors.
    ///
    /// Such a volume stays dirty, because only a checker can repair it.
    #[must_use]
    pub fn was_dirty(&self) -> bool {
        self.was_dirty
    }

    /// Returns the number of free blocks.
    ///
    /// It first frees the blocks of removed files that no handle uses. `time`
    /// becomes the time of their deletion.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata cannot be changed.
    pub fn free_blocks<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
    ) -> Result<u64> {
        self.release_leftovers(fs, time)?;
        let metadata = self.metadata.share();
        let reserved: u64 = metadata.reserved.iter().map(|&(_, count)| count).sum();
        Ok(metadata.free_blocks().saturating_sub(reserved))
    }

    /// Returns the number of free inodes. See [`free_blocks`](Self::free_blocks).
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata cannot be changed.
    pub fn free_inodes<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
    ) -> Result<u64> {
        self.release_leftovers(fs, time)?;
        Ok(self.metadata.share().free_inodes())
    }
}

/// Reads the layout of a volume with `open`, and moves it to the heap.
#[inline(never)]
fn open_layout<T>(fs: &mut T, open: fn(&mut T) -> Result<Ext>) -> Result<Box<Ext>> {
    Ok(try_box(open(fs)?)?)
}

/// Sets the checksum of the superblock, if the volume has checksums.
fn seal_superblock(ext: &Ext, bytes: &mut [u8]) {
    if ext.has_metadata_csum()
        && let Some(bytes) = bytes.first_chunk_mut()
    {
        let sum = compute_superblock_csum(bytes);
        bytes[superblock::CHECKSUM..].copy_from_slice(&sum.to_le_bytes());
    }
}

/// The features that the writer knows, or that need nothing from a writer.
const INCOMPAT_WRITABLE: IncompatFeatures = IncompatFeatures::FILETYPE
    .union(IncompatFeatures::EXTENTS)
    .union(IncompatFeatures::_64BIT)
    .union(IncompatFeatures::FLEX_BG)
    .union(IncompatFeatures::META_BG)
    .union(IncompatFeatures::EA_INODE)
    .union(IncompatFeatures::CSUM_SEED)
    .union(IncompatFeatures::LARGEDIR)
    .union(IncompatFeatures::INLINE_DATA)
    .union(IncompatFeatures::ENCRYPT)
    .union(IncompatFeatures::CASEFOLD)
    // `new` refuses it, and `recover` removes it.
    .union(IncompatFeatures::RECOVER);

/// See [`INCOMPAT_WRITABLE`].
const RO_COMPAT_WRITABLE: RoCompatFeatures = RoCompatFeatures::SPARSE_SUPER
    .union(RoCompatFeatures::LARGE_FILE)
    .union(RoCompatFeatures::HUGE_FILE)
    .union(RoCompatFeatures::GDT_CSUM)
    .union(RoCompatFeatures::DIR_NLINK)
    .union(RoCompatFeatures::EXTRA_ISIZE)
    .union(RoCompatFeatures::METADATA_CSUM)
    .union(RoCompatFeatures::VERITY)
    // `new` refuses it, and `recover` removes it.
    .union(RoCompatFeatures::ORPHAN_PRESENT);

fn check_features(ext: &Ext) -> Result<()> {
    let flags = ext.incompat.difference(INCOMPAT_WRITABLE).bits();
    if flags != 0 {
        return Err(ExtError::UnsupportedIncompatFeature { flags });
    }
    let flags = ext.ro_compat.difference(RO_COMPAT_WRITABLE).bits();
    if flags != 0 {
        return Err(ExtError::UnsupportedRoCompatFeature { flags });
    }
    if ext.compat.contains(CompatFeatures::EXCLUDE_BITMAP) {
        return Err(ExtError::NotWritable {
            reason: "it has snapshots",
        });
    }
    Ok(())
}

/// Checks the superblock fields that tell about the state of the volume.
fn check_state(ext: &Ext, bytes: &[u8]) -> Result<()> {
    const ERROR_COUNT: usize = 0x194;
    /// The Hurd has other fields in its inodes.
    const OS_HURD: u32 = 1;

    let refuse = |reason| Err(ExtError::NotWritable { reason });
    if ext.superblock_checksum() == ChecksumState::Invalid {
        return refuse("the checksum of its superblock is wrong");
    }
    if ext.ro_compat.contains(RoCompatFeatures::METADATA_CSUM) && ext.checksum_seed().is_none() {
        return refuse("it has an unknown checksum");
    }
    if le_u16(bytes, superblock::STATE) & STATE_ERROR != 0 || le_u32(bytes, ERROR_COUNT) != 0 {
        return refuse("its superblock has recorded errors");
    }
    if le_u32(bytes, superblock::CREATOR_OS) == OS_HURD {
        return refuse("it belongs to the Hurd");
    }
    if ext.has_journal()
        && ext.journal_inum() == 0
        && le_u32(bytes, superblock::JOURNAL_DEVICE) != 0
    {
        return Err(ExtError::UnsupportedJournalDevice);
    }
    Ok(())
}

/// Checks that the groups agree with the superblock and are on the source.
fn check_layout<T: Read + Seek>(ext: &Ext, fs: &mut T) -> Result<()> {
    /// The length of a directory entry has only 16 bits.
    const MAX_BLOCK_SIZE: u32 = 32 << 10;

    let refuse = |reason| Err(ExtError::NotWritable { reason });
    if ext.block_size() > MAX_BLOCK_SIZE {
        return refuse("its blocks are larger than 32 KiB");
    }
    let bits = ext.block_size() * 8;
    if ext.blocks_per_group > bits
        || ext.inodes_per_group > bits
        || !ext.inodes_per_group.is_multiple_of(8)
        || !ext.blocks_per_group.is_multiple_of(8)
    {
        return refuse("its groups do not fit in their bitmaps");
    }
    let inodes = u64::from(ext.inodes_per_group) * u64::from(ext.group_count());
    if u64::from(ext.inodes_count) > inodes || ext.first_inode() < 11 {
        return refuse("its number of inodes is invalid");
    }
    if u32::from(ext.inode_size()) > ext.block_size() {
        return refuse("its inodes are larger than its blocks");
    }
    if ext.size() > fs.seek(SeekFrom::End(0))? {
        return refuse("it is larger than its source");
    }
    let mut damaged = ext
        .group_checksums()
        .any(|state| state == ChecksumState::Invalid);
    if !ext.has_metadata_csum() && ext.has_gdt_csum() {
        damaged = !legacy_checksums_are_valid(ext, fs)?;
    }
    if damaged {
        return refuse("the checksum of a group is wrong");
    }
    Ok(())
}

/// Checks the CRC-16 checksums of the group descriptors.
fn legacy_checksums_are_valid<T: Read + Seek>(ext: &Ext, fs: &mut T) -> Result<bool> {
    let layout = &ext.gdt_layout;
    let size = usize::from(layout.desc_size());
    let mut block = try_zeroed(ext.block_size() as usize)?;
    for number in 0..layout.total_desc_blocks() {
        let place = crate::block_group::descriptor_block_loc(layout, number);
        read_at(fs, place * u64::from(ext.block_size()), &mut block)?;
        let first = number * layout.desc_per_block();
        for (group, bytes) in (first..ext.group_count()).zip(block.chunks_exact(size)) {
            let state = verify_group_descriptor_crc16(ext.uuid(), group, bytes);
            if state == ChecksumState::Invalid {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn read_at<T: Read + Seek>(fs: &mut T, offset: u64, data: &mut [u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.read_exact(data)?)
}

fn write_at<T: Write + Seek>(fs: &mut T, offset: u64, data: &[u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.write_all(data)?)
}

#[cfg(test)]
mod tests;
