//! Reader and writer for QNX6 Power-Safe filesystems.
//!
//! QNX6 stores two copy-on-write filesystem snapshots. Each snapshot has a
//! checksummed superblock and a serial number; the valid copy with the newer
//! serial owns the inode, allocation-bitmap, and long-filename trees exposed
//! by this crate. File data and all three metadata files use the same uniform
//! 16-pointer tree layout.
//!
//! When both snapshots validate, an exact directory tombstone in the newest
//! copy is paired with its live record in the preceding copy. The recovered
//! name remains readable and is explicitly marked deleted.
//!
//! [`Qnx6`] reads a volume. [`Qnx6Writer`] changes one, and makes a new snapshot each
//! time. The Linux driver and the tests of this crate checked its volumes, but no QNX
//! system did.
//!
//! The crate is `no_std` by default. Enable `std` to open a `std::fs::File`.

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

extern crate alloc;

mod error;
mod fs;
mod inode;
mod superblock;
#[cfg(test)]
mod tests;
mod tree;
mod write;

pub use error::{Qnx6Error, Result};
pub use fs::{Qnx6, Qnx6DirectoryEntry};
pub use inode::{Qnx6FileType, Qnx6Inode};
pub use superblock::{
    ByteOrder, QNX6_BOOT_AREA_SIZE, QNX6_DATA_AREA_OFFSET, QNX6_ROOT_INODE,
    QNX6_SUPERBLOCK_AREA_SIZE, QNX6_SUPERBLOCK_SIZE, Qnx6RootNode, Qnx6Superblock, SuperblockCopy,
    qnx6_crc32,
};

pub use write::{
    Qnx6AttributeChange, Qnx6Handle, Qnx6NewObject, Qnx6Object, Qnx6Times, Qnx6Writer,
};

pub use fsmnt_parser_core::io;
