//! The plug-in point for filesystem drivers.
//!
//! A driver implements [`FilesystemDriver`], and a program registers it in a
//! [`DriverRegistry`]. The registry selects the driver for a partition from its
//! first sectors, and the driver makes a
//! [`TargetFilesystem`](fsmnt_vfs::TargetFilesystem) from the bytes.
//!
//! This crate has no driver. `fsmnt-drivers` has the ones for the formats that
//! `fsmnt` knows, and a program can use its own ones without that crate.

mod driver;
mod fscrypt;
mod options;
mod registry;

pub use driver::{
    FilesystemDriver, FilesystemMemberDiscovery, FilesystemMemberId, ResolvedFilesystem,
    ResolvedMemberDiscovery, reject_unsupported_recovery,
};
pub use fscrypt::{FscryptKeySpec, FscryptKeySpecParseError};
pub use options::{FilesystemOpenOptions, FilesystemRoot, FilesystemRootParseError};
pub use registry::DriverRegistry;
