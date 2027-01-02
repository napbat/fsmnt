//! Cross-platform block-device abstraction for `fsmnt`.
//!
//! This crate goes from the bytes of a disk to the bytes of a partition or of a
//! volume, and tells which filesystem is there. It opens no filesystem and no
//! image file: see `fsmnt-driver-api` and `fsmnt-image`.
//!
//! - `HostDriveEnumerator` — the trait that lists and opens physical
//!   drives. `fsmnt-host` implements it for each system.
//!   This trait and the types that hold a path of the host need the feature
//!   `std`.
//! - [`DiskReader`] / [`DiskLayout`] — partition-table detection (GPT/MBR) and
//!   on-demand partition entry access over any [`ReadAt`] source.
//! - [`PartitionReader`] — a reader windowed to one partition's extent.
//! - [`LeadingGapReader`] — a volume whose first bytes the medium never
//!   carried, for an acquisition that began inside the filesystem.
//! - `HostVolumeResolver` / `LogicalVolume` — the graph edge from a
//!   physical partition extent to one or more operating-system logical block
//!   views, including stacked and multi-disk storage.
//! - [`DeviceSet`] / [`AssembledVolume`] — native multi-device
//!   filesystem input, and volumes that a RAID or a volume manager puts together.
//! - [`DetectedBootSector`] — filesystem/partition-table classification
//!   from raw boot-sector bytes. The portable parsing types and functions
//!   are re-exported from `fsmnt-parser-core` so this crate does not carry a
//!   second implementation.
//!
//! # Requests at the same time
//!
//! Each source is a [`ReadAt`], and each reader of this crate takes `&self`. No
//! reader holds a lock while it waits for its source, so many threads can read one
//! volume at the same time. A parser gets a [`ReadCursor`] of its own.
//! `SeekSource` is the exception, for a library of the host that has one
//! position.
//!
//! # Without the standard library
//!
//! The crate is `no_std` by default and needs `alloc`. The I/O traits are those
//! of [`fsmnt_parser_core::io`]: with the feature `std`, they are the traits of
//! `std::io`. Each error is a typed error. When it goes through an I/O trait,
//! the `io::Error` has its category and, with `std`, carries it.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod detection;
mod disk;
mod drive;
#[cfg(feature = "std")]
mod host;
mod reader;
mod source;

pub use detection::{
    detect_backup_boot_sector_at, detect_boot_sector_at, detect_boot_sector_within,
    ext_backup_superblock_at, ext_backup_superblock_info_at, f2fs_size_from_second_superblock,
};
pub use disk::{DiskLayout, DiskReader, PartitionError, ResolvedMbrPartition};
pub use drive::{HostDriveBusType, HostDriveError, HostDriveId, HostDriveResult};
pub use fsmnt_parser_core::block_map::{
    BlockMap, BlockMapError, ManagedVolume, Mapping, ParityLayout, Place, SecondParity, Segment,
    Syndrome,
};
pub use fsmnt_parser_core::boot_sector::{
    BOOT_SECTOR_SIZE, BTRFS_PRIMARY_SUPERBLOCK_OFFSET, BTRFS_SUPERBLOCK_MAGIC,
    BTRFS_SUPERBLOCK_PROBE_SIZE, BootSectorDiagnosis, BootSectorHeader, BootSectorUnknownReason,
    DetectedBootSector, DosBpb, ExFatBootSector, ExtBackupSuperblock, ExtRootInodeLocation,
    ExtStartCheck, ExtSuperblockInfo, FS_DETECT_PROBE_SIZE, Fat16Ebpb, Fat32Ebpb, FilesystemType,
    NtfsEbpb, ParseError, ParsedBootSector, diagnose_boot_sector, ext_backup_superblock_group,
    ext_backup_superblock_info, ext_root_inode_location, ext_root_inode_plausible, ext_start_check,
    ext_superblock_info, f2fs, is_btrfs_primary_superblock, parse_boot_sector,
};
pub use fsmnt_parser_core::io::{ReadAt, ReadCursor, WriteAt};
pub use fsmnt_parser_core::partition::{
    GptError, GptHeader, GptPartitionEntry, Mbr, MbrPartitionEntry, read_gpt_header,
};
#[cfg(feature = "std")]
pub use host::{
    HostDriveEnumerator, HostDriveInfo, HostVolumeResolver, LogicalVolume, SourceOrigin,
    VolumeSelectionError, select_logical_volume,
};
#[cfg(feature = "std")]
pub use reader::SeekSource;
pub use reader::{
    AbsentHead, LeadingGapReader, PartitionReader, RangeError, ReadSubstitutions, SectorError,
    SectorReader, SectorWriter, TolerantReader,
};
pub use source::{
    AssembledVolume, AssemblyError, BlockZone, BlockZoneCondition, BlockZoneReporter,
    BlockZoneType, DeviceMember, DeviceSet, DeviceSetError, LogicalVolumeId, PartitionAddress,
    PhysicalExtent, SourceMemberId, SourceSelection, VolumeReadError,
};
