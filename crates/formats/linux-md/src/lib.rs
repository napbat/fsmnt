//! Reads the metadata of Linux software RAID (`md`), and finds the bytes of its volumes.
//!
//! [`Member::read`] looks for a superblock on a disk or a partition. It knows
//! the formats 1.0, 1.1, 1.2 and 0.90, the last one in both byte orders.
//! [`volumes`] makes a [`BlockMap`](fsmnt_parser_core::block_map::BlockMap)
//! from the members of one array. The crate reads no content of the array.
//!
//! The formats 0.90 and 1.0 are at the end of their member. If a member is the
//! last partition of a disk, a superblock of the format 0.90 can also seem to
//! belong to the whole disk. Look at the partitions of a disk first.
//!
//! A disk of a DDF or Intel (IMSM) container is not a member. Another program
//! manages its metadata, and the arrays in it have a different form.

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod error;
mod map;
mod member;
#[cfg(test)]
mod tests;

pub use error::{MdError, Result, Unsupported};
pub use map::volumes;
pub use member::{Level, Member, Role, Version};
