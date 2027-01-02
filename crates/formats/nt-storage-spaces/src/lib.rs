//! Reads the metadata of the storage pools of Windows (Storage Spaces), and finds the
//! bytes of their virtual disks.
//!
//! Each physical disk has a partition of the pool, and some or all disks have a copy
//! of the same database. [`Member::read`] reads one disk, and [`volumes`] puts the
//! disks of a pool together. A virtual disk is like a whole physical disk: it has a
//! partition table.
//!
//! # Format
//!
//! Microsoft does not document this format. Numbers are big endian, except in the logs.
//!
//! - The partition has the GPT type `E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`. It starts
//!   with the header of the disk (`SPACEDB`), and the database follows at 4 KiB. The
//!   data area is 4 KiB after the region of the database.
//! - The database is a header (`SDBC`) and blocks of 64 bytes (`SDBB`). One or more
//!   blocks hold a record: the pool, a physical disk, a virtual disk, a tier or an
//!   extent. The copy with the highest sequence counts.
//! - An extent is the part of a physical disk for one column and one copy of a part of
//!   a virtual disk. It has one allocation unit, which is usually 256 MiB or 1 GiB.
//! - Each virtual disk has a second database on a hidden disk. It tells which columns
//!   have old data.
//! - Other hidden disks belong to one virtual disk: a write-back cache (`SPCACHE`), a
//!   table of the stripes of a parity that have data (`SPVDT`), and a table of the
//!   regions where copies can be different after a crash (`SPACEDRT`).
//!
//! # Layouts
//!
//! Chunks go round the columns of one row of extents. Each row starts at the first
//! column again. A parity has the *left symmetric* layout of RAID 5.
//!
//! # Data that is newer or not there
//!
//! - The cache has newer data than the extents, also after Windows stopped normally.
//!   The map has the sectors of the cache in place of the older ones.
//! - A stripe of a parity that is not in its table has no data. It reads as zeros, as
//!   in Windows. Its bytes can come from a deleted virtual disk.
//! - A part of a thin virtual disk without extents reads as zeros.
//! - A column with old data has no place in the map, also if no other copy is there.
//! - After a crash, the copies of a mirror can be different in the regions of the last
//!   writes. Each of them is a possible result of the crash. [`Copies`] tells whether
//!   Windows listed such regions. Windows lists them also after a normal shutdown.
//!
//! If a log is damaged or if a part of it is missing, the virtual disk has no map.
//!
//! # What is not supported
//!
//! [`unsupported_volumes`] returns these virtual disks with a [`Feature`]: dual parity,
//! parity over enclosures, nested mirrors, read caches, and the journal that Windows 10
//! and Windows Server 2022 and older ones use for the write cache. So a parity of these
//! systems has no map, because its journal can have newer data.
//!
//! # Proof
//!
//! - Tests compare the maps of more than 60 pools of Windows 11 (pool versions 28 and 29)
//!   with the extents that Windows listed, and read recorded data of two parities. The
//!   pools have all layouts that this crate maps, caches with data, tiers, and columns
//!   that Windows moved.
//! - The versions of the records before these pools, the flags of a commit that did not
//!   end, and the headers of version 1 and 2 come from the sources only. A record must
//!   have exactly the fields of its version.
//! - The zeros for a stripe without data come from the sources. The logs of the real
//!   pools agree: all bytes that Windows wrote are in a valid stripe or in the cache.
//!
//! # Sources
//!
//! - "How Windows Storage Spaces stores data" and the field tables of the records in
//!   [`DiscUtils`](https://github.com/LTRData/DiscUtils) (MIT license).
//! - The [format description](https://github.com/woffko/ms-storage-spaces-linux-project/blob/5113cd7aa8c4c8a586ef212d910f43d4d39ace2d/docs/storage-spaces-format.md)
//!   of ms-storage-spaces-linux-project. Its license is GPL 2. This crate has no code
//!   from it, and this repository does not contain its test data.
//! - Kim, Lee and Jeong, [Digital forensic investigation methodology for Storage
//!   Space](https://doi.org/10.1111/1556-4029.14992), 2022, describes the same
//!   structures. The two sources above cite it, and this crate takes nothing from it
//!   directly.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod cache;
mod checksum;
mod dirty_regions;
mod disk_header;
mod error;
mod field;
mod guid;
mod hidden;
mod layout;
mod locate;
mod log;
mod member;
mod pool;
mod record;
mod segments;
mod store;
mod valid_data;
mod volume;

pub use error::{Feature, Result, SpacesError, Structure};
pub use member::{DiskInfo, Member, SpaceInfo};
pub use pool::Disk;
pub use record::Resiliency;
pub use volume::{
    Copies, UnsupportedVolume, VirtualDisk, sector_size, unsupported_volumes, volumes,
};
