//! The virtual filesystem of `fsmnt`.
//!
//! [`TargetFilesystem`] is the interface of each filesystem here, and
//! [`WritableFilesystem`] its optional write side. The crate also has the types
//! that they use, the tree of a whole volume, and the namespace of several
//! filesystems.
//!
//! # Without the standard library
//!
//! The crate needs only `core` and `alloc`, so a driver of an operating system
//! can use it. [`FsError::kind`] gives the value to choose a status code from.
//!
//! The feature `std` adds what needs a host: `DirFilesystem`, `extract`,
//! `recover`, and the conversions of `SystemTime`.
#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

mod deleted;
#[cfg(feature = "std")]
mod directory;
mod entry;
mod error;
#[cfg(feature = "std")]
mod extract;
mod filesystem;
mod filter;
mod fstab;
mod handle;
mod mount;
mod namespace;
mod path;
#[cfg(feature = "std")]
mod time;
mod tree;

pub use deleted::{DeletedContent, DeletedFile};
#[cfg(feature = "std")]
pub use directory::DirFilesystem;
pub use entry::{FsEntry, FsEntryFlags, FsMetadata};
pub use error::{FsError, FsErrorKind, FsResult};
#[cfg(feature = "std")]
pub use extract::{
    ExtractError, ExtractFailure, ExtractReport, RenamedEntry, SkippedLink, extract, recover,
};
pub use filesystem::{MetadataChange, TargetFilesystem, WritableFilesystem};
pub use filter::filter_entries;
pub use fstab::{Fstab, FstabEntry, FstabParseError, FstabSource};
pub use handle::{OpenedDirectory, OpenedFile, OpenedTarget};
pub use mount::{MountAccess, MountConfig};
pub use namespace::MountNamespace;
pub use nostdio::{NoProgress, Progress};
pub use path::{normalize_path, relative_path};
#[cfg(feature = "std")]
pub use time::{from_system_time, to_system_time};
pub use tree::{FsTree, FsTreeBuilder, TreeEntry, TreeMetadata, read_directories};
