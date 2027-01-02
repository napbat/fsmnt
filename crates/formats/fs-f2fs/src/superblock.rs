//! The superblock and the geometry of a volume.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_lossy_string, try_push, try_string, try_zeroed};

use crate::checksum::checksum;
use crate::io::ReadAt;
use crate::{F2fsError, Result};

/// The magic number at the start of a superblock.
pub const F2FS_MAGIC: u32 = 0xF2F5_2010;
/// The offset of a superblock in its block. The first superblock is in block 0,
/// and the second one is in block 1.
pub const F2FS_SUPERBLOCK_OFFSET: u64 = 1024;
/// The size of a superblock in bytes.
pub const F2FS_SUPERBLOCK_SIZE: usize = 3072;

/// Each segment has 2^9 blocks. Linux accepts no other value.
pub(crate) const LOG_BLOCKS_PER_SEGMENT: u32 = 9;
pub(crate) const BLOCKS_PER_SEGMENT: u32 = 1 << LOG_BLOCKS_PER_SEGMENT;
const MAX_SEGMENTS: u32 = 16 * 1024 * 1024 / 2;
/// A page has at most 64 KiB in the systems that use F2FS.
const LOG_BLOCK_SIZES: core::ops::RangeInclusive<u32> = 12..=16;

const CHECKSUM_OFFSET: usize = 3068;
const VOLUME_NAME: core::ops::Range<usize> = 124..1148;
const DEVICES: usize = 2201;
const DEVICE_SIZE: usize = 68;
pub(crate) const MAX_DEVICES: usize = 8;
const PATH_SIZE: usize = 64;

/// The bits of the field `feature`.
pub(crate) mod feature {
    pub(crate) const ENCRYPTION: u32 = 0x1;
    pub(crate) const PROJECT_QUOTA: u32 = 0x10;
    pub(crate) const INODE_CHECKSUM: u32 = 0x20;
    pub(crate) const FLEXIBLE_INLINE_XATTR: u32 = 0x40;
    pub(crate) const INODE_CREATION_TIME: u32 = 0x100;
    pub(crate) const SUPERBLOCK_CHECKSUM: u32 = 0x800;
    pub(crate) const CASEFOLD: u32 = 0x1000;
    pub(crate) const COMPRESSION: u32 = 0x2000;
    pub(crate) const PACKED_SUMMARY: u32 = 0x1_0000;
}

/// A device of a volume over several devices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct F2fsDevice {
    path: String,
    segments: u32,
}

impl F2fsDevice {
    /// Returns the path that the device had when the volume was made.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the number of segments on the device. The first device has the
    /// superblocks in addition.
    #[must_use]
    pub const fn segments(&self) -> u32 {
        self.segments
    }
}

/// A validated superblock.
#[derive(Clone, Eq, PartialEq)]
pub struct F2fsSuperblock {
    version: (u16, u16),
    log_block_size: u32,
    /// The blocks of the volume, with the metadata.
    block_count: u64,
    features: u32,
    uuid: [u8; 16],
    volume_name: String,
    quota_inodes: [u32; 3],
    encoding: u16,
    encoding_flags: u16,
    devices: Vec<F2fsDevice>,
    pub(crate) segment_count_nat: u32,
    pub(crate) segment_count_main: u32,
    pub(crate) segment0_blkaddr: u32,
    pub(crate) cp_blkaddr: u32,
    pub(crate) nat_blkaddr: u32,
    pub(crate) main_blkaddr: u32,
    pub(crate) cp_payload: u32,
}

impl fmt::Debug for F2fsSuperblock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("F2fsSuperblock")
            .field("version", &self.version)
            .field("block_size", &self.block_size())
            .field("block_count", &self.block_count)
            .field("features", &format_args!("{:#x}", self.features))
            .field("uuid", &self.uuid)
            .field("volume_name", &self.volume_name)
            .field("devices", &self.devices)
            .finish_non_exhaustive()
    }
}

impl F2fsSuperblock {
    /// Reads and validates a superblock. `bytes` starts at the superblock, which is
    /// [`F2FS_SUPERBLOCK_OFFSET`] bytes after the start of its block.
    ///
    /// # Errors
    ///
    /// Returns an error if the magic number, the checksum or the geometry is not
    /// valid, or if an allocation fails.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let bytes = bytes
            .get(..F2FS_SUPERBLOCK_SIZE)
            .ok_or(F2fsError::InvalidSuperblock("it is too short"))?;
        if le_u32(bytes, 0) != F2FS_MAGIC {
            return Err(F2fsError::InvalidMagic);
        }
        let features = le_u32(bytes, 2180);
        if features & feature::SUPERBLOCK_CHECKSUM != 0
            && (le_u32(bytes, 32) as usize != CHECKSUM_OFFSET
                || !is_checksum(
                    checksum(&bytes[..CHECKSUM_OFFSET]),
                    le_u32(bytes, CHECKSUM_OFFSET),
                ))
        {
            return Err(F2fsError::InvalidSuperblock("the checksum is wrong"));
        }
        check_geometry(bytes)?;
        let name = bytes[VOLUME_NAME].as_chunks::<2>().0;
        let name = name.iter().map(|unit| u16::from_le_bytes(*unit));
        let name = char::decode_utf16(name.take_while(|unit| *unit != 0));
        Ok(Self {
            version: (le_u16(bytes, 4), le_u16(bytes, 6)),
            log_block_size: le_u32(bytes, 16),
            block_count: le_u64(bytes, 36),
            features,
            uuid: core::array::from_fn(|index| bytes[108 + index]),
            volume_name: try_string(name.map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)))?,
            quota_inodes: [2745, 2749, 2753].map(|at| le_u32(bytes, at)),
            encoding: le_u16(bytes, 2758),
            encoding_flags: le_u16(bytes, 2760),
            devices: parse_devices(bytes)?,
            segment_count_nat: le_u32(bytes, 60),
            segment_count_main: le_u32(bytes, 68),
            segment0_blkaddr: le_u32(bytes, 72),
            cp_blkaddr: le_u32(bytes, 76),
            nat_blkaddr: le_u32(bytes, 84),
            main_blkaddr: le_u32(bytes, 92),
            cp_payload: le_u32(bytes, 1664),
        })
    }

    /// Reads the first valid superblock of a source, and returns which copy it is: 0 or
    /// 1.
    ///
    /// # Errors
    ///
    /// Returns an error if neither copy is valid, if the source fails, or if an
    /// allocation fails.
    pub fn read<R: ReadAt + ?Sized>(reader: &R) -> Result<(Self, usize)> {
        let mut bytes = try_zeroed(F2FS_SUPERBLOCK_SIZE)?;
        let mut read = |block: u64| -> Result<Self> {
            reader.read_exact_at(block + F2FS_SUPERBLOCK_OFFSET, &mut bytes)?;
            Self::parse(&bytes)
        };
        let first_error = match read(0) {
            Ok(superblock) => return Ok((superblock, 0)),
            Err(F2fsError::OutOfMemory) => return Err(F2fsError::OutOfMemory),
            Err(error) => error,
        };
        // Only the superblock itself has the size of a block.
        for log_block_size in LOG_BLOCK_SIZES {
            match read(1 << log_block_size) {
                Ok(superblock) if superblock.log_block_size == log_block_size => {
                    return Ok((superblock, 1));
                }
                Err(F2fsError::OutOfMemory) => return Err(F2fsError::OutOfMemory),
                Ok(_) | Err(_) => {}
            }
        }
        Err(first_error)
    }

    /// Returns the major and the minor version of the format.
    #[must_use]
    pub const fn version(&self) -> (u16, u16) {
        self.version
    }

    /// Returns the size of a block in bytes, from 4 KiB to 64 KiB.
    #[must_use]
    pub const fn block_size(&self) -> u32 {
        1 << self.log_block_size
    }

    /// The size of a block as a length in memory.
    pub(crate) const fn block_bytes(&self) -> usize {
        1 << self.log_block_size
    }

    pub(crate) const fn log_block_size(&self) -> u32 {
        self.log_block_size
    }

    /// Returns the size of the volume in blocks, with its metadata.
    #[must_use]
    pub const fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Returns the raw feature bits.
    #[must_use]
    pub const fn features(&self) -> u32 {
        self.features
    }

    pub(crate) const fn has(&self, feature: u32) -> bool {
        self.features & feature != 0
    }

    /// Returns the UUID of the volume.
    #[must_use]
    pub const fn uuid(&self) -> &[u8; 16] {
        &self.uuid
    }

    /// Returns the label of the volume.
    #[must_use]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    /// Returns whether the volume can have encrypted files.
    #[must_use]
    pub const fn supports_encryption(&self) -> bool {
        self.has(feature::ENCRYPTION)
    }

    /// Returns whether the volume can have compressed files.
    #[must_use]
    pub const fn supports_compression(&self) -> bool {
        self.has(feature::COMPRESSION)
    }

    /// Returns whether a directory can ignore the case of its names.
    #[must_use]
    pub const fn supports_casefold(&self) -> bool {
        self.has(feature::CASEFOLD)
    }

    /// Returns whether the files have the time when they were made.
    #[must_use]
    pub const fn has_creation_time(&self) -> bool {
        self.has(feature::INODE_CREATION_TIME)
    }

    /// Returns the inode numbers of the quota files for users, groups and projects, or
    /// zero for a file that does not exist. No directory has them.
    #[must_use]
    pub const fn quota_inodes(&self) -> [u32; 3] {
        self.quota_inodes
    }

    /// Returns the encoding of the names in casefolded directories: 1 for UTF-8
    /// with the tables of Unicode 12.1, or 0 if the volume has none.
    #[must_use]
    pub const fn encoding(&self) -> u16 {
        self.encoding
    }

    /// Returns the raw flags of the encoding.
    #[must_use]
    pub const fn encoding_flags(&self) -> u16 {
        self.encoding_flags
    }

    /// Returns the devices of a volume over several devices, or an empty list.
    #[must_use]
    pub fn devices(&self) -> &[F2fsDevice] {
        &self.devices
    }

    /// The first address after the main area.
    pub(crate) const fn main_end(&self) -> u32 {
        // `check_geometry` makes sure that this fits.
        self.main_blkaddr + (self.segment_count_main << LOG_BLOCKS_PER_SEGMENT)
    }

    pub(crate) const fn is_main_block(&self, block: u32) -> bool {
        self.main_blkaddr <= block && block < self.main_end()
    }
}

/// Checks the values that Linux also checks, in `sanity_check_raw_super`.
fn check_geometry(bytes: &[u8]) -> Result<()> {
    let invalid = |reason| Err(F2fsError::InvalidSuperblock(reason));
    if !LOG_BLOCK_SIZES.contains(&le_u32(bytes, 16)) {
        return invalid("the size of a block is not supported");
    }
    if le_u32(bytes, 20) != LOG_BLOCKS_PER_SEGMENT {
        return invalid("a segment does not have 512 blocks");
    }
    let segments = le_u32(bytes, 48);
    let [checkpoint, sit, nat, ssa, main] = [52, 56, 60, 64, 68].map(|at| le_u32(bytes, at));
    let parts = [checkpoint, sit, nat, ssa, main];
    // A volume that is always read-only has no segment summaries.
    if segments > MAX_SEGMENTS
        || parts.iter().any(|part| *part > segments)
        || [checkpoint, sit, nat, main].contains(&0)
    {
        return invalid("a number of segments is not possible");
    }
    if le_u32(bytes, 44).checked_mul(le_u32(bytes, 24)) != Some(main) {
        return invalid("the sections do not fill the main area");
    }
    if u64::from(segments) > le_u64(bytes, 36) >> LOG_BLOCKS_PER_SEGMENT {
        return invalid("the volume has fewer blocks than its segments");
    }
    // The areas follow each other, and the first one starts at segment 0.
    let mut start = u64::from(le_u32(bytes, 72));
    for (at, part) in [76, 80, 84, 88, 92].into_iter().zip(parts) {
        if u64::from(le_u32(bytes, at)) != start {
            return invalid("an area does not start at the end of the one before");
        }
        start += u64::from(part) << LOG_BLOCKS_PER_SEGMENT;
    }
    // The two largest addresses have a special meaning.
    if start > u64::from(u32::MAX) - 2 {
        return invalid("the main area ends after the last address");
    }
    if checkpoint < 2 || nat % 2 != 0 {
        return invalid("the checkpoint or the node table does not have two copies");
    }
    if le_u32(bytes, 1664) >= BLOCKS_PER_SEGMENT - 8 {
        return invalid("the checkpoint is too large");
    }
    if [96, 100, 104].map(|at| le_u32(bytes, at)) != [3, 1, 2] {
        return invalid("a reserved inode has another number");
    }
    Ok(())
}

fn parse_devices(bytes: &[u8]) -> Result<Vec<F2fsDevice>> {
    let mut devices = Vec::new();
    let records = bytes[DEVICES..].as_chunks::<DEVICE_SIZE>().0;
    for record in records.iter().take(MAX_DEVICES) {
        let path = &record[..PATH_SIZE];
        let length = path.iter().position(|byte| *byte == 0);
        let path = &path[..length.unwrap_or(PATH_SIZE)];
        if path.is_empty() {
            break;
        }
        let device = F2fsDevice {
            path: try_lossy_string(path)?,
            segments: le_u32(record, PATH_SIZE),
        };
        try_push(&mut devices, device)?;
    }
    let total: u64 = devices
        .iter()
        .map(|device| u64::from(device.segments))
        .sum();
    if !devices.is_empty() && total != u64::from(le_u32(bytes, 48)) {
        return Err(F2fsError::InvalidSuperblock(
            "the devices do not have all segments",
        ));
    }
    Ok(devices)
}
