//! Read-only parser for F2FS, the filesystem of most Android phones.
//!
//! [`F2fs`] opens a volume and reads inodes, directories, extended attributes and
//! files. All reads take `&self`, so many threads can use one volume at the same
//! time.
//!
//! # After an unclean stop
//!
//! `fsync` writes only the node blocks of a file, and a checkpoint includes them
//! later. [`F2fs::new`] finds the node blocks after the last checkpoint and applies
//! them in memory, as Linux does when it mounts the volume. Nothing changes on the
//! medium. [`F2fsView::Checkpoint`] shows the state of the checkpoint instead.
//!
//! # Features
//!
//! - `zstd` decodes zstd clusters with the crate `structured-zstd`. That crate has
//!   the license Apache-2.0 only, which is not compatible with GPL-2.0-only.
//!   Without the feature, such a cluster gives [`F2fsError::ZstdDisabled`].
//! - `unicode-casefold` compares all letters in a casefolded directory, and not
//!   only the ones of ASCII.
//! - `std` takes the I/O traits from `std::io`.

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod casefold;
mod checkpoint;
mod checksum;
mod device;
mod directory;
mod error;
mod file;
mod fscrypt;
mod identify;
mod inode;
mod node;
mod recovery;
mod scan;
mod superblock;
mod volume;
mod xattr;

pub use checkpoint::F2fsCheckpoint;
pub use directory::{F2fsDirEntry, F2fsListedName};
pub use error::{DecompressionFault, F2fsError, Result};
pub use file::F2fsFile;
pub use fscrypt::{
    FscryptKeyDescriptor, FscryptKeyIdentifier, FscryptKeyUnwrapError, FscryptKeyUnwrapper,
    FscryptMasterKey, FscryptPolicy, FscryptPolicyKind,
};
pub use fsmnt_parser_core::io;
pub use inode::{F2fsCompression, F2fsFileType, F2fsInode, F2fsTimestamp};
pub use recovery::F2fsRecovery;
pub use scan::F2fsRecord;
pub use superblock::{
    F2FS_MAGIC, F2FS_SUPERBLOCK_OFFSET, F2FS_SUPERBLOCK_SIZE, F2fsDevice, F2fsSuperblock,
};
pub use volume::{F2FS_ROOT_INODE, F2fs, F2fsView};
pub use xattr::F2fsXattr;
