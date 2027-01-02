//! Readers for raw, EWF, VHD and VHDX disk images, and a writer for raw images and
//! fixed VHD files.
//!
//! # Without the standard library
//!
//! The crate needs only `core` and `alloc`, so a driver of an operating system
//! can use it. [`ImageReader::from_reader`] opens an image that one reader holds.
//! For a differencing disk, open each file as a [`VhdLayer`] or a [`VhdxLayer`],
//! find the parent with [`ImageLayer::parent_paths`], and put the two together
//! with [`VirtualDisk::with_parent`]. [`PlainMedia`] also writes.
//!
//! The feature `std` adds what needs a host: `ImageReader::open`, which finds the
//! parent files and waits for another writer, the EWF format, `ImageWriter` and
//! `copy_media`.
#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

#[cfg(feature = "std")]
mod chain;
mod container;
#[cfg(feature = "std")]
mod copy;
mod error;
#[cfg(feature = "std")]
mod ewf;
mod format;
mod layer;
#[cfg(feature = "std")]
mod lock;
mod plain;
mod reader;
mod util;
mod vhd;
mod vhdx;
#[cfg(feature = "std")]
mod writer;

pub use container::ImageContainer;
#[cfg(feature = "std")]
pub use copy::{CopyError, CopyReport, copy_media};
pub use error::ImageError;
#[cfg(feature = "std")]
pub use error::{ImageOpenError, ParentSearchError};
pub use format::ImageFormat;
pub use layer::{ImageLayer, LayerRead, ParentPath, ParentPathKind, VirtualDisk};
pub use plain::PlainMedia;
pub use reader::ImageReader;
pub use vhd::{VhdError, VhdIdentity, VhdLayer};
pub use vhdx::{Guid, VhdxError, VhdxLayer};
#[cfg(feature = "std")]
pub use writer::ImageWriter;
