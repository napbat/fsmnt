//! Cross-platform block-device abstraction for `fsmnt`.
//!
//! This crate goes from the bytes of a disk to the bytes of a partition or of a
//! volume, and tells which filesystem is there. It opens no filesystem and no
//! image file: see `fsmnt-driver-api` and `fsmnt-image`.
//!
//! - [`HostDriveEnumerator`] — the trait that lists and opens physical
//!   drives. `fsmnt-host` implements it for each system.
//! - [`DiskReader`] / [`DiskLayout`] — partition-table detection (GPT/MBR) and
//!   on-demand partition entry access over any `Read + Seek` source.
//! - [`PartitionReader`] — a reader windowed to one partition's extent.
//! - [`LeadingGapReader`] — a volume whose first bytes the medium never
//!   carried, for an acquisition that began inside the filesystem.
//! - [`HostVolumeResolver`] / [`LogicalVolume`] — the graph edge from a
//!   physical partition extent to one or more operating-system logical block
//!   views, including stacked and multi-disk storage.
//! - [`DeviceSet`] / [`AssembledVolume`] — native multi-device
//!   filesystem input, and volumes that a RAID or a volume manager puts together.
//! - [`DetectedBootSector`] — filesystem/partition-table classification
//!   from raw boot-sector bytes. The portable parsing types and functions
//!   are re-exported from `fsmnt-parser-core` so this crate does not carry a
//!   second implementation.
//!
//! Device-facing I/O traits come from `nostdio` with its `std` feature at
//! this boundary. Filesystem-format crates remain independently
//! `no_std`-capable.

mod detection;
mod disk;
mod drive;
mod io;
mod reader;
mod source;

pub use detection::{
    detect_backup_boot_sector_at, detect_boot_sector_at, detect_boot_sector_within,
    ext_backup_superblock_at, ext_backup_superblock_info_at,
};
pub use disk::{DiskLayout, DiskReader, ResolvedMbrPartition};
pub use drive::{
    HostDriveBusType, HostDriveEnumerator, HostDriveError, HostDriveId, HostDriveInfo,
    HostDriveResult,
};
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
    ext_superblock_info, is_btrfs_primary_superblock, parse_boot_sector,
};
pub use fsmnt_parser_core::partition::{
    GptHeader, GptPartitionEntry, Mbr, MbrPartitionEntry, read_gpt_header,
};
pub use io::{DeviceReader, DeviceWriter};
pub use reader::{
    AbsentHead, LeadingGapReader, PartitionReader, ReadSubstitutions, SectorReader, TolerantReader,
};
pub use source::{
    AssembledVolume, AssemblyError, BlockZone, BlockZoneCondition, BlockZoneReporter,
    BlockZoneType, DeviceMember, DeviceSet, DeviceSetError, HostVolumeResolver, LogicalVolume,
    LogicalVolumeId, PartitionAddress, PhysicalExtent, SourceMemberId, SourceOrigin,
    SourceSelection, VolumeSelectionError, select_logical_volume,
};
