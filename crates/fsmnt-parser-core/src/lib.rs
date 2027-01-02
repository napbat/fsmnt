//! Portable foundations shared by filesystem-format parsers.
//!
//! This crate is the canonical owner of parser I/O and error traits,
//! traversal interfaces, boot-sector detection, and MBR/GPT byte
//! structures. It is `no_std` by default; consumers that need
//! `std::io` compatibility must opt into the `std` feature explicitly.

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod block_map;
pub mod bytes;
#[cfg(feature = "unicode-casefold")]
pub mod casefold;
mod checksum;
pub mod deleted;
/// Error types shared by filesystem parsers.
pub mod error;
pub mod io;
/// Fallible iterator traits for reader-backed data.
pub mod iter;

pub mod boot_sector;
pub mod memory;
pub mod open_files;
pub mod partition;
pub mod reserved;
pub mod simd;
pub mod sync;
pub mod traverse;

pub use boot_sector::{
    BOOT_SECTOR_SIZE, BTRFS_PRIMARY_SUPERBLOCK_OFFSET, BTRFS_SUPERBLOCK_MAGIC,
    BTRFS_SUPERBLOCK_PROBE_SIZE, BootSectorDiagnosis, BootSectorUnknownReason, DetectedBootSector,
    ExtBackupSuperblock, ExtRootInodeLocation, ExtStartCheck, ExtSuperblockInfo,
    FS_DETECT_PROBE_SIZE, diagnose_boot_sector, ext_backup_superblock_group,
    ext_backup_superblock_info, ext_root_inode_location, ext_root_inode_plausible, ext_start_check,
    ext_superblock_info, ext4_crc16, is_btrfs_primary_superblock,
};
pub use checksum::{crc32c, crc32c_update, is_checksum};
pub use error::{ErrorKind, ParserError, io_error_kind};
pub use io::{Attached, FsReadSeek};
pub use iter::{FsTryIterator, FsTryIteratorExt, FsTryIteratorType};
pub use simd::SimdLevel;
pub use traverse::{EntryKind, FsDirEntry, FsDirectory, FsId, walk_dir};
