//! Exact byte layouts for fixed-size Btrfs metadata records.

use crate::key::RawDiskKey;
use zerocopy::{
    FromBytes, I64, Immutable, IntoBytes, KnownLayout, LittleEndian as LE, U16, U32, U64, Unaligned,
};

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawTimespec {
    pub(crate) seconds: I64<LE>,
    pub(crate) nanoseconds: U32<LE>,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawInodeItem {
    pub(crate) generation: U64<LE>,
    pub(crate) trans_id: U64<LE>,
    pub(crate) size: U64<LE>,
    pub(crate) allocated_bytes: U64<LE>,
    pub(crate) _block_group: U64<LE>,
    pub(crate) link_count: U32<LE>,
    pub(crate) user_id: U32<LE>,
    pub(crate) group_id: U32<LE>,
    pub(crate) mode: U32<LE>,
    pub(crate) _device: U64<LE>,
    pub(crate) flags: U64<LE>,
    pub(crate) sequence: U64<LE>,
    pub(crate) _reserved: [U64<LE>; 4],
    pub(crate) accessed: RawTimespec,
    pub(crate) changed: RawTimespec,
    pub(crate) modified: RawTimespec,
    pub(crate) created: RawTimespec,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawRootItemLegacy {
    pub(crate) inode: RawInodeItem,
    pub(crate) generation: U64<LE>,
    pub(crate) root_directory_id: U64<LE>,
    pub(crate) logical: U64<LE>,
    pub(crate) _byte_limit: U64<LE>,
    pub(crate) bytes_used: U64<LE>,
    pub(crate) last_snapshot: U64<LE>,
    pub(crate) flags: U64<LE>,
    pub(crate) references: U32<LE>,
    pub(crate) drop_progress: RawDiskKey,
    pub(crate) drop_level: u8,
    pub(crate) level: u8,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawRootItemExtension {
    pub(crate) generation: U64<LE>,
    pub(crate) uuid: [u8; 16],
    pub(crate) parent_uuid: [u8; 16],
    pub(crate) _received_uuid: [u8; 16],
    pub(crate) changed_transaction_id: U64<LE>,
    pub(crate) created_transaction_id: U64<LE>,
    pub(crate) _sent_transaction_id: U64<LE>,
    pub(crate) _received_transaction_id: U64<LE>,
    pub(crate) changed: RawTimespec,
    pub(crate) created: RawTimespec,
    pub(crate) _sent: RawTimespec,
    pub(crate) _received: RawTimespec,
    pub(crate) _reserved: [U64<LE>; 8],
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawRootItem {
    pub(crate) legacy: RawRootItemLegacy,
    pub(crate) extension: RawRootItemExtension,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawDirectoryItemHeader {
    pub(crate) location: RawDiskKey,
    pub(crate) transaction_id: U64<LE>,
    pub(crate) data_length: U16<LE>,
    pub(crate) name_length: U16<LE>,
    pub(crate) file_type: u8,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFileExtentHeader {
    pub(crate) generation: U64<LE>,
    pub(crate) ram_bytes: U64<LE>,
    pub(crate) compression: u8,
    pub(crate) encryption: u8,
    pub(crate) other_encoding: U16<LE>,
    pub(crate) kind: u8,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawFileExtentRegular {
    pub(crate) header: RawFileExtentHeader,
    pub(crate) disk_logical: U64<LE>,
    pub(crate) disk_bytes: U64<LE>,
    pub(crate) extent_offset: U64<LE>,
    pub(crate) logical_bytes: U64<LE>,
}

pub(crate) const INODE_ITEM_SIZE: usize = core::mem::size_of::<RawInodeItem>();
pub(crate) const ROOT_ITEM_LEGACY_SIZE: usize = core::mem::size_of::<RawRootItemLegacy>();
pub(crate) const ROOT_ITEM_SIZE: usize = core::mem::size_of::<RawRootItem>();
pub(crate) const DIR_ITEM_HEADER_SIZE: usize = core::mem::size_of::<RawDirectoryItemHeader>();
pub(crate) const FILE_EXTENT_INLINE_HEADER_SIZE: usize =
    core::mem::size_of::<RawFileExtentHeader>();
pub(crate) const FILE_EXTENT_REGULAR_SIZE: usize = core::mem::size_of::<RawFileExtentRegular>();

const _: [(); 12] = [(); core::mem::size_of::<RawTimespec>()];
const _: [(); 160] = [(); INODE_ITEM_SIZE];
const _: [(); 239] = [(); ROOT_ITEM_LEGACY_SIZE];
const _: [(); 200] = [(); core::mem::size_of::<RawRootItemExtension>()];
const _: [(); 439] = [(); ROOT_ITEM_SIZE];
const _: [(); 30] = [(); DIR_ITEM_HEADER_SIZE];
const _: [(); 21] = [(); FILE_EXTENT_INLINE_HEADER_SIZE];
const _: [(); 53] = [(); FILE_EXTENT_REGULAR_SIZE];
