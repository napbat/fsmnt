//! Inodes and the layout of their blocks.

use core::ops::Range;

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::is_checksum;

use crate::checksum::update;
use crate::superblock::feature;
use crate::{F2fsError, F2fsSuperblock, Result};

/// The fixed fields end here, and the area for addresses starts.
pub(crate) const ADDRESSES: usize = 360;
/// The size of the numbers of the five nodes below an inode.
const NODE_NUMBERS_SIZE: usize = 5 * 4;
/// The size of the footer at the end of each node block.
pub(crate) const FOOTER_SIZE: usize = 24;
const NAME: usize = 92;
const MAX_NAME: usize = 255;
const EXTENT: usize = 348;
const CHECKSUM: usize = 368;
/// The size of the extended attributes in an inode without a size field.
const DEFAULT_INLINE_XATTR_ADDRESSES: u16 = 50;
/// The smallest area for names in an inode, in addresses.
const MIN_INLINE_ADDRESSES: usize = 10;
/// The logarithm of the blocks of a cluster.
const LOG_CLUSTER_SIZES: core::ops::RangeInclusive<u8> = 2..=8;

mod inline {
    pub(super) const XATTR: u8 = 0x01;
    pub(super) const DATA: u8 = 0x02;
    pub(super) const DENTRY: u8 = 0x04;
    pub(super) const EXTRA_ATTRIBUTES: u8 = 0x20;
}

mod advise {
    pub(super) const ENCRYPTED: u8 = 0x04;
    pub(super) const KEEP_SIZE: u8 = 0x10;
    pub(super) const VERITY: u8 = 0x40;
}

mod flag {
    pub(super) const COMPRESSED: u32 = 0x4;
    pub(super) const CASEFOLD: u32 = 0x4000_0000;
    pub(super) const DEVICE_ALIAS: u32 = 0x8000_0000;
}

/// The kind of a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum F2fsFileType {
    /// A regular file.
    Regular,
    /// A directory.
    Directory,
    /// A symbolic link.
    SymbolicLink,
    /// A named pipe.
    Fifo,
    /// A character device.
    CharacterDevice,
    /// A block device.
    BlockDevice,
    /// A socket.
    Socket,
    /// The value is not known.
    Unknown,
}

impl F2fsFileType {
    pub(crate) const fn from_mode(mode: u16) -> Self {
        match mode >> 12 {
            0o10 => Self::Regular,
            0o04 => Self::Directory,
            0o12 => Self::SymbolicLink,
            0o01 => Self::Fifo,
            0o02 => Self::CharacterDevice,
            0o06 => Self::BlockDevice,
            0o14 => Self::Socket,
            _ => Self::Unknown,
        }
    }

    /// The kind that a directory entry states.
    pub(crate) const fn from_entry(value: u8) -> Self {
        match value {
            1 => Self::Regular,
            2 => Self::Directory,
            3 => Self::CharacterDevice,
            4 => Self::BlockDevice,
            5 => Self::Fifo,
            6 => Self::Socket,
            7 => Self::SymbolicLink,
            _ => Self::Unknown,
        }
    }
}

/// A time in seconds since 1970, and the nanoseconds after it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct F2fsTimestamp {
    /// The seconds. They are negative before 1970.
    pub seconds: i64,
    /// The nanoseconds, as the inode has them. A damaged inode can have more than
    /// one second here.
    pub nanoseconds: u32,
}

/// The algorithm of a compressed file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum F2fsCompression {
    /// LZO1X.
    Lzo,
    /// LZ4.
    Lz4,
    /// Zstandard.
    Zstd,
    /// LZO1X with codes for runs of zeros.
    LzoRle,
}

/// How the clusters of a compressed file are stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Clusters {
    pub(crate) algorithm: F2fsCompression,
    pub(crate) log_blocks: u8,
    pub(crate) has_checksum: bool,
}

/// The metadata of a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct F2fsInode {
    number: u32,
    mode: u16,
    advise: u8,
    inline: u8,
    uid: u32,
    gid: u32,
    links: u32,
    pub(crate) size: u64,
    blocks: u64,
    block_size: u32,
    accessed: F2fsTimestamp,
    changed: F2fsTimestamp,
    modified: F2fsTimestamp,
    created: Option<F2fsTimestamp>,
    generation: u32,
    pub(crate) directory_depth: u32,
    pub(crate) directory_level: u8,
    pub(crate) xattr_node: u32,
    flags: u32,
    parent: u32,
    project: u32,
    device: u32,
    /// The additional fields, in units of an address.
    extra_addresses: u16,
    inline_xattr_addresses: u16,
    clusters: Option<Clusters>,
}

impl F2fsInode {
    /// Reads the inode from its node block. The caller checked the footer.
    pub(crate) fn parse(number: u32, block: &[u8], superblock: &F2fsSuperblock) -> Result<Self> {
        let invalid = |reason| F2fsError::InvalidInode {
            inode: number,
            reason,
        };
        let inline = block[3];
        let flags = le_u32(block, 80);
        let mode = le_u16(block, 0);
        let extra_size = if inline & inline::EXTRA_ATTRIBUTES != 0 {
            usize::from(le_u16(block, ADDRESSES))
        } else {
            0
        };
        let has_field = |end: usize| ADDRESSES + extra_size >= end;
        let inline_xattr_addresses = if superblock.has(feature::FLEXIBLE_INLINE_XATTR) {
            if has_field(364) {
                le_u16(block, 362)
            } else {
                0
            }
        } else if inline & (inline::XATTR | inline::DENTRY) != 0 {
            DEFAULT_INLINE_XATTR_ADDRESSES
        } else {
            0
        };
        let used = extra_size / 4 + usize::from(inline_xattr_addresses);
        if !extra_size.is_multiple_of(4)
            || used + 1 + MIN_INLINE_ADDRESSES > inode_addresses(block.len())
        {
            return Err(invalid("the areas do not fit in its block"));
        }
        if superblock.has(feature::INODE_CHECKSUM) && has_field(CHECKSUM + 4) {
            check_checksum(number, block, superblock)?;
        }

        let file_type = F2fsFileType::from_mode(mode);
        let time = |seconds, nanoseconds| F2fsTimestamp {
            seconds: le_u64(block, seconds).cast_signed(),
            nanoseconds: le_u32(block, nanoseconds),
        };
        let addresses = ADDRESSES + extra_size;
        let is_compressed = superblock.has(feature::COMPRESSION)
            && flags & flag::COMPRESSED != 0
            && file_type == F2fsFileType::Regular
            && has_field(396);
        Ok(Self {
            number,
            mode,
            advise: block[2],
            inline,
            uid: le_u32(block, 4),
            gid: le_u32(block, 8),
            links: le_u32(block, 12),
            size: le_u64(block, 16),
            blocks: le_u64(block, 24),
            block_size: superblock.block_size(),
            accessed: time(32, 56),
            changed: time(40, 60),
            modified: time(48, 64),
            created: (superblock.has(feature::INODE_CREATION_TIME) && has_field(384))
                .then(|| time(372, 380)),
            generation: le_u32(block, 68),
            directory_depth: le_u32(block, 72),
            directory_level: block[347],
            xattr_node: le_u32(block, 76),
            flags,
            parent: le_u32(block, 84),
            project: if superblock.has(feature::PROJECT_QUOTA) && has_field(368) {
                le_u32(block, 364)
            } else {
                0
            },
            device: device_number(le_u32(block, addresses), le_u32(block, addresses + 4)),
            extra_addresses: le_u16(block, ADDRESSES) / 4 * u16::from(extra_size != 0),
            inline_xattr_addresses,
            clusters: if is_compressed {
                Some(Clusters::parse(block).map_err(invalid)?)
            } else {
                None
            },
        })
    }

    /// Returns the inode number.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// Returns the kind of the file.
    #[must_use]
    pub const fn file_type(&self) -> F2fsFileType {
        F2fsFileType::from_mode(self.mode)
    }

    /// Returns the kind and the permissions as in `st_mode`.
    #[must_use]
    pub const fn mode(&self) -> u16 {
        self.mode
    }

    /// Returns the user that owns the file.
    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Returns the group that owns the file.
    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Returns the number of hard links. It is zero for a file that was deleted
    /// while a program had it open.
    #[must_use]
    pub const fn links(&self) -> u32 {
        self.links
    }

    /// Returns the size of the content in bytes. For an encrypted symbolic link,
    /// this is the size of the stored data.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the bytes of the blocks that the file uses, without its inode.
    #[must_use]
    pub const fn allocated_size(&self) -> u64 {
        self.blocks
            .saturating_sub(1)
            .saturating_mul(self.block_size as u64)
    }

    /// Returns the time of the last access.
    #[must_use]
    pub const fn accessed(&self) -> F2fsTimestamp {
        self.accessed
    }

    /// Returns the time of the last change of the inode.
    #[must_use]
    pub const fn changed(&self) -> F2fsTimestamp {
        self.changed
    }

    /// Returns the time of the last change of the content.
    #[must_use]
    pub const fn modified(&self) -> F2fsTimestamp {
        self.modified
    }

    /// Returns the time when the file was made, if the volume has it.
    #[must_use]
    pub const fn created(&self) -> Option<F2fsTimestamp> {
        self.created
    }

    /// Returns the generation, which is different for each use of the number.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns the flags of `chattr`.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// Returns the inode number of the directory that had the file when the inode
    /// was written. It can be old, and a file with several links has others too.
    #[must_use]
    pub const fn parent(&self) -> u32 {
        self.parent
    }

    /// Returns the project identifier, or zero.
    #[must_use]
    pub const fn project(&self) -> u32 {
        self.project
    }

    /// Returns the major and the minor number of a device file.
    #[must_use]
    pub const fn device(&self) -> Option<(u32, u32)> {
        match self.file_type() {
            F2fsFileType::CharacterDevice | F2fsFileType::BlockDevice => Some((
                self.device >> 8 & 0xFFF,
                self.device & 0xFF | self.device >> 12 & 0xF_FF00,
            )),
            _ => None,
        }
    }

    /// Returns whether the content, the names or the link target are encrypted.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.advise & advise::ENCRYPTED != 0
    }

    /// Returns whether Linux checks the content with fs-verity. This parser reads
    /// the content without this check.
    #[must_use]
    pub const fn is_verity(&self) -> bool {
        self.advise & advise::VERITY != 0
    }

    /// Returns whether the directory does not distinguish upper and lower case.
    #[must_use]
    pub const fn is_casefolded(&self) -> bool {
        self.flags & flag::CASEFOLD != 0
    }

    /// Returns the algorithm of a compressed file. Some of its clusters can be
    /// stored as they are.
    #[must_use]
    pub const fn compression(&self) -> Option<F2fsCompression> {
        match self.clusters {
            Some(clusters) => Some(clusters.algorithm),
            None => None,
        }
    }

    pub(crate) const fn clusters(&self) -> Option<Clusters> {
        self.clusters
    }

    pub(crate) const fn has_inline_data(&self) -> bool {
        self.inline & inline::DATA != 0
    }

    pub(crate) const fn has_inline_entries(&self) -> bool {
        self.inline & inline::DENTRY != 0
    }

    /// Whether the size can be smaller than the blocks of the file.
    pub(crate) const fn keeps_size(&self) -> bool {
        self.advise & (advise::KEEP_SIZE | advise::VERITY) != 0
    }

    /// Whether the file shows the blocks of a device of the volume.
    pub(crate) const fn is_device_alias(&self) -> bool {
        self.flags & flag::DEVICE_ALIAS != 0
    }

    /// The place of the inline data or the inline entries in the block.
    pub(crate) fn inline_data(&self, block_size: usize) -> Range<usize> {
        let addresses = self.address_range(block_size);
        // The first address is reserved.
        addresses.start + 4..addresses.end
    }

    /// The place of the extended attributes in the block.
    pub(crate) fn inline_xattrs(&self, block_size: usize) -> Range<usize> {
        let end = ADDRESSES + 4 * inode_addresses(block_size);
        if self.inline & inline::XATTR == 0 {
            return end..end;
        }
        end - 4 * usize::from(self.inline_xattr_addresses)..end
    }

    /// The place of the block addresses in the block.
    pub(crate) fn address_range(&self, block_size: usize) -> Range<usize> {
        let start = ADDRESSES + 4 * usize::from(self.extra_addresses);
        let end = ADDRESSES + 4 * inode_addresses(block_size);
        start..end - 4 * usize::from(self.inline_xattr_addresses)
    }

    /// The number of block addresses in the inode.
    pub(crate) fn inode_addresses(&self, block_size: usize) -> u64 {
        self.whole_clusters(self.address_range(block_size).len() / 4)
    }

    /// The number of block addresses in a direct node.
    pub(crate) fn node_addresses(&self, block_size: usize) -> u64 {
        self.whole_clusters(node_numbers(block_size))
    }

    /// A cluster does not cross the end of a node.
    fn whole_clusters(&self, addresses: usize) -> u64 {
        let log_blocks = self.clusters.map_or(0, |clusters| clusters.log_blocks);
        (addresses >> log_blocks << log_blocks) as u64
    }
}

impl Clusters {
    fn parse(block: &[u8]) -> Result<Self, &'static str> {
        let log_blocks = block[393];
        if !LOG_CLUSTER_SIZES.contains(&log_blocks) {
            return Err("the size of a cluster is not possible");
        }
        Ok(Self {
            algorithm: match block[392] {
                0 => F2fsCompression::Lzo,
                1 => F2fsCompression::Lz4,
                2 => F2fsCompression::Zstd,
                3 => F2fsCompression::LzoRle,
                _ => return Err("the compression is not known"),
            },
            log_blocks,
            has_checksum: le_u16(block, 394) & 1 != 0,
        })
    }
}

/// The number of addresses in the block of an inode, with all its other areas.
const fn inode_addresses(block_size: usize) -> usize {
    (block_size - ADDRESSES - NODE_NUMBERS_SIZE - FOOTER_SIZE) / 4
}

/// The number of addresses or node numbers in any other node.
pub(crate) const fn node_numbers(block_size: usize) -> usize {
    (block_size - FOOTER_SIZE) / 4
}

/// Returns the number of one of the five nodes below the inode: two direct ones,
/// two indirect ones, and a double indirect one.
pub(crate) fn child_node(block: &[u8], index: usize) -> u32 {
    let start = block.len() - FOOTER_SIZE - NODE_NUMBERS_SIZE;
    le_u32(block, start + 4 * index)
}

/// Returns the name that the file had when its inode was written.
pub(crate) fn last_name(block: &[u8]) -> Option<&[u8]> {
    let length = le_u32(block, 88) as usize;
    (1..=MAX_NAME)
        .contains(&length)
        .then(|| &block[NAME..NAME + length])
}

/// Returns the hash after the name, which an encrypted and casefolded directory
/// needs.
pub(crate) fn last_name_hash(block: &[u8]) -> Option<u32> {
    let end = NAME + last_name(block)?.len();
    (end + 4 <= NAME + MAX_NAME).then(|| le_u32(block, end))
}

/// Returns the largest extent: its first block in the file, its address and its
/// length.
pub(crate) fn extent(block: &[u8]) -> (u32, u32, u32) {
    let [first, address, length] = [0, 4, 8].map(|at| le_u32(block, EXTENT + at));
    (first, address, length)
}

/// An old inode has the device number in the first address, in 16 bits.
const fn device_number(old: u32, new: u32) -> u32 {
    if old != 0 { old & 0xFFFF } else { new }
}

fn check_checksum(number: u32, block: &[u8], superblock: &F2fsSuperblock) -> Result<()> {
    let stored = le_u32(block, CHECKSUM);
    let mut actual = update(!0, superblock.uuid());
    actual = update(actual, &number.to_le_bytes());
    // The generation is the start value too, and not only a field.
    actual = update(actual, &block[68..72]);
    actual = update(actual, &block[..CHECKSUM]);
    actual = update(actual, &[0; 4]);
    actual = update(actual, &block[CHECKSUM + 4..]);
    if !is_checksum(actual, stored) {
        return Err(F2fsError::InodeChecksum {
            inode: number,
            stored,
            actual,
        });
    }
    Ok(())
}
