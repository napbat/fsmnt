//! Reads the metadata of the dynamic disks of Windows (LDM), and finds the bytes of its volumes.
//!
//! The Logical Disk Manager keeps the same database on each disk of a *disk
//! group*. [`Member::read`] reads one disk, and [`volumes`] puts the disks of a
//! group together.
//!
//! # Format
//!
//! All numbers are big endian.
//!
//! - The private header (`PRIVHEAD`) gives the GUID of the disk and of its group,
//!   and the place of the public region (the content) and of the private region
//!   (the database). On an MBR disk it is in sector 6, and the private region is
//!   the last MiB of the disk. On a GPT disk the private region is a partition,
//!   and the header is in its last sector. There are backup copies.
//! - The table of contents (`TOCBLOCK`) gives the region of the database in the
//!   private region.
//! - The database is a header (`VMDB`) and slots of one size (`VBLK`). One or more
//!   slots hold a record: a volume, a component, a partition, a disk or the disk
//!   group.
//!
//! A volume has components, which are its copies. A component has partitions,
//! and it puts them one after the other, or makes a stripe set or a RAID 5 from
//! them. A partition is a range in the public region of a disk.
//!
//! # RAID 5
//!
//! Windows uses the *left symmetric* layout. `libldm` maps the volumes with
//! the target `raid5_ls` of the device mapper. The RAID 5 images of Windows Server
//! 2003 R2 and 2008 R2 in its tests agree: of the four rotating layouts, only
//! left symmetric gives an NTFS volume whose MFT records are in order.
//!
//! # Transactions
//!
//! Windows first adds the new records of a change, and then it deletes the old
//! ones. Each record and the header tell how far the change is. Before the commit,
//! this crate uses the old records. After the commit, it uses the new ones. The
//! header has the number of records for both cases, and the crate checks it.
//!
//! # Sources
//!
//! The format comes from the
//! [LDM documentation](https://flatcap.github.io/linux-ntfs/ldm/), from
//! `block/partitions/ldm.c` of Linux, and from
//! [libldm](https://github.com/mdbooth/libldm). This crate has no code from them.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod contents;
mod database;
mod error;
mod field;
mod guid;
mod locate;
mod member;
mod private_header;
mod record;
mod volume;

pub use database::DatabaseState;
pub use error::{LdmError, Result, Structure};
pub use member::{DiskInfo, Member, PartitionInfo, VolumeInfo, VolumeKind};
pub use volume::{UnsupportedVolume, unsupported_volumes, volumes};
