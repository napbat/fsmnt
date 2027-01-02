//! Shared support for filesystem integration tests.
//!
//! This crate is intended only for workspace dev-dependencies. Keeping fixture
//! I/O here prevents integration-test utilities from entering the parsers'
//! normal or `no_std` dependency graphs.

mod allocation;
pub mod apfs;
#[cfg(feature = "bitlocker")]
pub mod bitlocker;
mod blocking;
#[cfg(feature = "compression")]
pub mod compression;
mod crash;
mod disk;
pub mod exfat;
pub mod ext;
pub mod fat;
mod fixture;
pub mod ldm;
mod locks;
pub mod ntfs;
pub mod qnx6;
mod reader;
mod shared_image;
mod stack;
pub mod storage_spaces;
mod stress;
#[cfg(feature = "vfs")]
mod vfs;

pub use allocation::{FailingAllocator, count_allocations, fail_each_allocation, is_out_of_memory};
pub use blocking::{BlockingSource, Gate};
pub use crash::CrashDrive;
#[cfg(feature = "device")]
pub use disk::memory_device_member;
pub use disk::{single_partition_mbr, write_mbr_partition_entry, write_ntfs_boot_sector};
#[cfg(feature = "zstd")]
pub use fixture::read_zstd_fixture;
pub use fixture::{fixture_path, live_device_id, read_optional_fixture, read_required_fixture};
pub use fsmnt_parser_core::io::Cursor;
pub use locks::{DataSource, at_unlock, checked_locks};
pub use reader::{CountingReader, IoStats, MutatingReader};
pub use shared_image::SharedImage;
pub use stack::stack_depth;
pub use stress::{Random, stress};
#[cfg(feature = "vfs")]
pub use vfs::{check_changing_listing, check_listing};
