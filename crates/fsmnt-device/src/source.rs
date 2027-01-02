//! Physical and operating-system logical volume source modelling.
//!
//! A partition table identifies a physical extent, but that extent can feed
//! zero, one, or several operating-system logical volumes. This module keeps
//! discovery, source selection, and reader ownership separate so platform
//! crates can represent stacked and multi-device storage accurately.
//!
//! Automatic selection opens one unambiguous logical volume and does not
//! fall back to physical access. Explicit raw selection produces a
//! [`DeviceSet`]. A filesystem-native mapper such as Btrfs consumes that set
//! directly; a storage-volume parser can instead derive a [`BlockMap`](fsmnt_parser_core::block_map::BlockMap)
//! and make an [`AssembledVolume`] before opening a single-device
//! filesystem.

mod assembled;
mod device_set;
mod volume;
mod zones;

pub use assembled::{AssembledVolume, AssemblyError, VolumeReadError};
pub use device_set::{DeviceMember, DeviceSet, DeviceSetError, SourceMemberId};
pub use volume::{LogicalVolumeId, PartitionAddress, PhysicalExtent, SourceSelection};
pub use zones::{BlockZone, BlockZoneCondition, BlockZoneReporter, BlockZoneType};
