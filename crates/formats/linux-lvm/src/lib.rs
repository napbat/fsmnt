//! Reads the metadata of the Linux volume manager LVM2, and finds the bytes of
//! its volumes.
//!
//! [`Member::read`] reads one physical volume: the label, the header, the
//! metadata areas and the text in them. [`volumes`] puts the members of one
//! volume group together, and [`unsupported_volumes`] gives the volumes that it
//! leaves out, with the reason.
//!
//! # A member without metadata text
//!
//! LVM can keep the text on only some of the physical volumes of a group
//! (`--metadatacopies 0`, or an area that it ignores). Such a member does not
//! know its group, and [`Member::group`] gives [`NO_GROUP`], which is all zeros.
//! Use [`Member::lists`] to find its group: add the member to each group that has
//! a member that lists it. [`volumes`] takes it like any other member.
//!
//! # Images that are not current
//!
//! An image of a RAID can be older than the others, because its disk was away
//! for some time. The text does not always say so. So [`Member::read`] also reads
//! the superblocks that the kernel keeps in the `_rmeta_` volumes, and an image
//! that failed or that is not fully rebuilt is a column without a place.
//!
//! The crate is `no_std` by default and needs `alloc`. With the `std` feature,
//! the I/O traits are those of `std::io`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod area;
mod checksum;
mod disk;
mod error;
mod group;
mod label;
mod map;
mod member;
mod superblock;
#[cfg(test)]
mod tests;
mod text;
mod uuid;

/// The I/O traits through which a member is read.
pub use fsmnt_parser_core::io;

pub use error::{AreaFault, LabelFault, LvmError, Result, TextError, TextFault};
pub use group::{LogicalVolume, PhysicalVolume, VolumeGroup};
pub use label::DataArea;
pub use map::{UnsupportedReason, UnsupportedVolume, unsupported_volumes, volumes};
pub use member::{Member, NO_GROUP};
pub use uuid::Uuid;
