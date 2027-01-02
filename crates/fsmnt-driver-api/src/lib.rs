//! The plug-in point for filesystem drivers.
//!
//! A driver implements [`FilesystemDriver`], and a program registers it in a
//! [`DriverRegistry`]. The registry selects the driver for a partition from its
//! first sectors, and the driver makes a
//! [`TargetFilesystem`](fsmnt_vfs::TargetFilesystem) from the bytes.
//!
//! This crate has no driver. `fsmnt-drivers` has the ones for the formats that
//! `fsmnt` knows, and a program can use its own ones without that crate.
//!
//! # Without the standard library
//!
//! The crate needs only `core` and `alloc`. The feature `std` adds the clock of
//! the system as the default [`Clock`], and the key files of [`FscryptKeySpec`].
#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

mod clock;
mod driver;
mod error;
mod fscrypt;
mod options;
mod registry;

pub use clock::Clock;
pub use driver::{
    FilesystemDriver, FilesystemMemberDiscovery, FilesystemMemberId, ResolvedFilesystem,
    ResolvedMemberDiscovery, reject_unsupported_recovery, reject_unsupported_repair,
    reject_unsupported_root,
};
pub use error::OpenError;
pub use fscrypt::{FscryptKeyRef, FscryptKeySpec, FscryptKeySpecParseError, MissingFscryptKey};
pub use options::{FilesystemOpenOptions, FilesystemRoot, FilesystemRootParseError};
pub use registry::DriverRegistry;
