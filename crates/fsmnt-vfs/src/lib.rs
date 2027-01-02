//! The virtual filesystem of `fsmnt`.
//!
//! Defines the [`TargetFilesystem`] trait that filesystem sources implement
//! to become mountable, its supporting types, the [`DirFilesystem`]
//! host-directory backend, and platform-neutral helpers shared by the mount
//! backends.  This crate has no platform-specific dependencies.

mod deleted;
mod directory;
mod entry;
mod error;
mod extract;
mod filesystem;
mod filter;
mod fstab;
mod handle;
mod mount;
mod namespace;
mod path;
mod time;
mod tree;

pub use deleted::{DeletedContent, DeletedFile};
pub use directory::DirFilesystem;
pub use entry::{FsEntry, FsEntryFlags, FsMetadata};
pub use error::{FsError, FsResult};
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
pub use path::normalize_path;
pub use time::{from_system_time, to_system_time};
pub use tree::{FsTree, FsTreeBuilder, TreeEntry, TreeMetadata};
