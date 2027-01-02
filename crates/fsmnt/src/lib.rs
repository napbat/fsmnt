//! Read drives, disk images, partitions and filesystems, and mount them.
//!
//! The library is for programs that work with disks: forensic tools, disk usage
//! programs, recovery tools and filesystem drivers. Each layer works alone:
//!
//! | To work with                           | Start at                                    |
//! |----------------------------------------|---------------------------------------------|
//! | a drive or an image                    | [`Disk`]                                    |
//! | one partition, or its bytes            | [`Partition`]                               |
//! | a volume of this computer, such as `C:`| [`SystemVolume`]                            |
//! | the files of a filesystem              | [`Volume`]                                  |
//! | all files at one time                  | [`FsTree`]                                  |
//! | LVM, a RAID or dynamic disks           | [`ManagedVolume`]                           |
//! | one filesystem on several partitions   | [`Volume::from_members`]                    |
//! | damaged or incomplete media            | [`open_image_with_options`], [`scan_image`] |
//! | a new filesystem format                | [`driver::FilesystemDriver`]                |
//! | a filesystem of the program itself     | [`TargetFilesystem`]                        |
//!
//! ```rust,no_run
//! use fsmnt::{Disk, SystemVolume};
//!
//! // The files of an image, without a mount.
//! let mut volume = Disk::image("disk.vhdx").open_partition(2)?;
//! for entry in volume.read_dir("Users")? {
//!     println!("{} {}", entry.name, entry.metadata.size);
//! }
//!
//! // All files of a live volume. On NTFS this takes seconds for millions of them.
//! let tree = SystemVolume::containing("C:\\")?.open()?.tree()?;
//! println!("{} files and directories", tree.len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Features
//!
//! - `mount` (default): the mount backends, which need FUSE or Dokan. A program
//!   that only reads can turn it off with `default-features = false`.
//! - `ntfs`, `fat`, `exfat`, `ext`, `apfs`, `btrfs`, `f2fs`, `qnx6`, `bitlocker`,
//!   `lvm`, `md`, `ldm` and `storage-spaces` (all default): the formats. Without the
//!   default features, a program turns on the ones that it needs.
//!
//! # Mounting
//!
//! [`mount`] shows any [`TargetFilesystem`] as a volume of the system.
//!
//! Presents a filesystem implementation as a browsable volume so users can
//! inspect and copy files with standard OS tools. A mount is read-only unless
//! its [`MountConfig`] asks for changes and the filesystem has a
//! [`writer`](TargetFilesystem::writer).
//!
//! | Platform       | Backend  | Mount target                |
//! |----------------|----------|-----------------------------|
//! | macOS / Linux  | FUSE     | directory mountpoint        |
//! | Windows        | Dokan    | drive letter or directory   |
//!
//! # Mounting a directory
//!
//! ```rust,no_run
//! use fsmnt::{DirFilesystem, MountConfig, mount};
//!
//! let fs = DirFilesystem::new("./export");
//! mount(
//!     Box::new(fs),
//!     "Z:",
//!     &MountConfig::new("fsmnt", "Evidence"),
//!     || println!("mounted"),
//! )
//! .unwrap();
//! ```
//!
//! [`mount`] blocks until the process is asked to stop or the volume is
//! unmounted; [`unmount`] does the latter from anywhere, including from
//! another process, and [`is_mounted`] reports whether a mountpoint is
//! live.
//!
//! # Mounting block devices
//!
//! The [`device`] layer provides cross-platform block-device access:
//! enumeration and raw opening of physical drives ([`HostDrives`] on
//! Windows/Linux/macOS), GPT/MBR partition-table parsing, physical-to-logical
//! volume resolution, multi-member raw sources, and boot-sector filesystem
//! detection. Platform openers use the [`proxy`] helper automatically when
//! direct block-device access is denied. Device mounts select a unique
//! operating-system logical view by default; raw access is always explicit.
//!
//! The [`drivers`] layer supplies the parser adapters: NTFS, FAT12/16/32,
//! `exFAT`, ext2/3/4, APFS, Btrfs, F2FS, QNX6 Power-Safe, and `BitLocker`
//! (which unlocks to NTFS).
//! [`drivers::default_registry`] returns a [`driver::DriverRegistry`] with
//! every driver that needs no configuration; `BitLocker` credentials ride
//! on [`drivers::BitLockerDriver`], which
//! [`drivers::registry_with_bitlocker`] adds.
//!
//! ```rust,no_run
//! use fsmnt::device::HostDriveId;
//! use fsmnt::{HostDrives, MountConfig, drivers, mount, open_device_partition};
//!
//! let drive = HostDriveId::new("0");
//! let opened = open_device_partition::<HostDrives>(&drive, 0, &drivers::default_registry())?;
//! let config = MountConfig::new("ntfs", "Evidence").with_total_bytes(opened.size_bytes);
//! mount(opened.filesystem, "Z:", &config, || {})?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`driver::DriverRegistry`] remains the plug-in point: consumers can
//! register their own [`driver::FilesystemDriver`] implementations
//! alongside (or instead of) the built-in ones, and
//! [`open_device_partition`] uses whichever registry it is handed.
//!
//! Raw, Expert Witness Format, VHD, and VHDX images can be opened through
//! [`open_image()`] or [`open_image_with_options`]. Segment sets, sparse blocks,
//! and VHD/VHDX differencing chains are decoded into the same seekable
//! [`ImageContainer`] media view consumed by the filesystem drivers.
//!
//! # Finding the filesystem, on an image or a drive
//!
//! A whole-disk image does not start with a filesystem, and neither does a
//! drive. Every way of saying *where* one is applies to both:
//!
//! | to say                              | image                             | drive                                    |
//! |-------------------------------------|-----------------------------------|------------------------------------------|
//! | what is on it                       | [`image_layout`]                  | [`drive_layout`]                         |
//! | what is *really* on it              | [`scan_image`]                    | [`scan_drive`]                           |
//! | open the N-th table entry           | [`ImageOpenOptions::with_partition`] | [`open_device_partition`]             |
//! | open the N-th filesystem a scan finds | [`ImageOpenOptions::with_scan`] | [`PartitionOpenOptions::with_scan`]      |
//! | open at a byte offset               | [`ImageOpenOptions::with_offset`] | [`open_device_at_offset`]                |
//! | read the table in 4 KiB sectors     | [`ImageOpenOptions::with_sector_size`] | [`PartitionOpenOptions::with_sector_size`] |
//!
//! [`image_layout`] and [`drive_layout`] share their enumeration, so an
//! image acquired from a drive and the drive itself number their partitions
//! identically:
//!
//! ```rust,no_run
//! use fsmnt::{ImageOpenOptions, drivers, image_layout, open_image_with_options};
//!
//! for partition in image_layout("disk.bin")?.partitions {
//!     println!("{:?} {:?}", partition.ordinal, partition.detected);
//! }
//! let options = ImageOpenOptions::new().with_partition(3);
//! let opened = open_image_with_options("disk.bin", &drivers::default_registry(), options)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Whichever way a volume was located, the result records it — as
//! [`OpenedImage::layout_origin`] or [`OpenedPartition::layout_origin`] —
//! because a table read from the media, a table recovered from its backup
//! copy, a table invented by a scan, and a raw byte offset are four
//! different claims about the same bytes.
//!
//! # Damaged and partial images
//!
//! When the table and the media disagree, [`scan_image`] reads the decoded
//! media once and reports every offset that starts a filesystem, folding ext
//! backup superblocks into the filesystem they corroborate; each
//! [`LayoutPartition`] carries the [`missing_bytes`](LayoutPartition::missing_bytes)
//! the image is short of its declared extent; and a filesystem that opens
//! from a window smaller than it claims reports the shortfall as
//! [`OpenedImage::truncated_by`]. Partition tables written in 4 KiB sectors
//! are read as such, either on request
//! ([`ImageOpenOptions::with_sector_size`]) or by detection
//! ([`ImageLayout::sector_size_auto_detected`]).

pub use fsmnt_vfs::{
    AttributeEntry, AttributeNames, AttributeWrite, CaseRule, DeletedContent, DeletedEvidence,
    DeletedFile, Detail, DetailChange, DetailMask, DeviceNumber, DirFilesystem, ExtractError,
    ExtractFailure, ExtractReport, ExtractedEntry, FileKind, FileRef, FsDetails, FsEntry,
    FsEntryFlags, FsError, FsErrorKind, FsMetadata, FsResult, FsTree, FsTreeBuilder, Fstab,
    FstabEntry, FstabParseError, FstabSource, ListDetail, ListEntry, ListOutcome, ListPosition,
    MetadataChange, MountAccess, MountConfig, MountNamespace, NameLimit, NameUnit, NewEntry,
    NewKind, NoProgress, OpenedDirectory, OpenedFile, OpenedTarget, Progress, RenamedEntry,
    SkippedLink, StreamEntry, TargetFilesystem, TimeRule, TreeEntry, TreeMetadata, VolumeFeatures,
    VolumeInfo, WritableFilesystem, extract, extract_with, filter_entries, normalize_path, recover,
};

pub use fsmnt_device as device;
pub use fsmnt_driver_api as driver;
pub use fsmnt_drivers as drivers;
pub use fsmnt_hostfile::HostFile;
pub use fsmnt_image::{
    CopyError, CopyReport, ImageContainer, ImageFormat, ImageOpenError, ImageReader, ImageWriter,
    NewImage, copy_media,
};
pub use fsmnt_proxy as proxy;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod disk;
mod layout;
mod open;
mod scan;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub use disk::{
    Disk, DiskError, ManagedVolume, ManagedVolumes, Partition, SelectVolumeError, SystemVolume,
    Volume,
};
#[cfg(feature = "mount")]
pub use fsmnt_mount::{MountError, is_mounted, mount, unmount};
pub use layout::{
    DriveLayout, DriveLayoutError, DriveLayoutOptions, ImageLayout, ImageLayoutOptions, LayoutKind,
    LayoutOrigin, LayoutPartition, drive_layout, image_layout, image_layout_with_options,
    image_layout_with_sector_size,
};
pub use open::{
    FstabError, FstabMountError, ImageOpenOptions, OpenDeviceError, OpenImageError, OpenedImage,
    OpenedPartition, PartitionOpenOptions, missing_filesystem_bytes, open_device_at_offset,
    open_device_partition, open_device_partition_with_fstab, open_device_partition_with_options,
    open_image, open_image_with_fstab, open_image_with_options,
};
pub use scan::{
    DEFAULT_STRIDE, ExtBackupSuperblock, MediaScanError, ScanError, ScanHit, ScanHitKind,
    ScanOptions, mountable_hits, scan_drive, scan_image, scan_image_with_options, scan_media,
};

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub use fsmnt_host::HostDrives;
