//! B-tree block headers, leaf items, and internal pointers.

use alloc::vec::Vec;

use crate::bytes::slice;
use crate::checksum::ChecksumType;
use crate::item::{CHUNK_TREE_OBJECT_ID, FS_TREE_OBJECT_ID, ROOT_TREE_OBJECT_ID};
use crate::key::{DiskKey, RawDiskKey};
use crate::{BtrfsError, Result};
use fsmnt_parser_core::memory::{try_push, try_to_vec};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, LittleEndian as LE, U32, U64, Unaligned,
};

const HEADER_FLAG_WRITTEN: u64 = 1;
const MAX_TREE_LEVEL: u8 = 8;
const EXTENT_TREE_OBJECT_ID: u64 = 2;
const DEVICE_TREE_OBJECT_ID: u64 = 4;

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
struct RawTreeHeader {
    checksum: [u8; 32],
    fsid: [u8; 16],
    logical: U64<LE>,
    flags: U64<LE>,
    _chunk_tree_uuid: [u8; 16],
    generation: U64<LE>,
    owner: U64<LE>,
    item_count: U32<LE>,
    level: u8,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
struct RawLeafItem {
    key: RawDiskKey,
    data_offset: U32<LE>,
    data_size: U32<LE>,
}

#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
#[repr(C)]
struct RawNodePointer {
    key: RawDiskKey,
    logical: U64<LE>,
    generation: U64<LE>,
}

const HEADER_SIZE: usize = core::mem::size_of::<RawTreeHeader>();
const LEAF_ITEM_SIZE: usize = core::mem::size_of::<RawLeafItem>();
const NODE_POINTER_SIZE: usize = core::mem::size_of::<RawNodePointer>();
const _: [(); 101] = [(); HEADER_SIZE];
const _: [(); 25] = [(); LEAF_ITEM_SIZE];
const _: [(); 33] = [(); NODE_POINTER_SIZE];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TreeRoot {
    pub(crate) tree_id: u64,
    pub(crate) logical: u64,
    pub(crate) level: u8,
    pub(crate) expected_generation: Option<u64>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TreeItem {
    pub(crate) key: DiskKey,
    pub(crate) data: Vec<u8>,
}

impl TreeItem {
    pub(crate) fn try_clone(&self) -> Result<Self> {
        ItemRef::from(self).to_item()
    }
}

/// An item whose data is in a block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ItemRef<'b> {
    pub(crate) key: DiskKey,
    pub(crate) data: &'b [u8],
}

impl ItemRef<'_> {
    pub(crate) fn to_item(self) -> Result<TreeItem> {
        Ok(TreeItem {
            key: self.key,
            data: try_to_vec(self.data)?,
        })
    }
}

impl<'b> From<&'b TreeItem> for ItemRef<'b> {
    fn from(item: &'b TreeItem) -> Self {
        Self {
            key: item.key,
            data: &item.data,
        }
    }
}

/// A block that a walk over a tree has to read, and what its parent knows of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockPointer {
    pub(crate) logical: u64,
    pub(crate) level: u8,
    pub(crate) generation: Option<u64>,
    /// `None` for the root of a tree.
    pub(crate) first_key: Option<DiskKey>,
}

impl From<TreeRoot> for BlockPointer {
    fn from(root: TreeRoot) -> Self {
        Self {
            logical: root.logical,
            level: root.level,
            generation: root.expected_generation,
            first_key: None,
        }
    }
}

/// What a validated block tells about itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockHeader {
    logical: u64,
    pub(crate) generation: u64,
    pub(crate) owner: u64,
    level: u8,
    count: usize,
}

/// A validated block of a tree, with the bytes that it was read into.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TreeBlock {
    header: BlockHeader,
    data: Vec<u8>,
}

/// The result of [`TreeBlock::find_predecessor`].
pub(crate) enum Predecessor {
    /// The item is below this child.
    Below(BlockPointer),
    Found(Option<TreeItem>),
}

impl BlockHeader {
    /// Validates a complete block: the checksum, the identity, the order of the
    /// keys, and the place of each item.
    pub(crate) fn parse(
        data: &[u8],
        logical: u64,
        expected_level: u8,
        tree_uuids: &[[u8; 16]],
        checksum_type: ChecksumType,
        sector_size: u32,
    ) -> Result<Self> {
        Self::verify(data, logical, checksum_type)?;
        Self::parse_verified(data, logical, expected_level, tree_uuids, sector_size)
    }

    /// Validates the checksum of a complete block.
    pub(crate) fn verify(data: &[u8], logical: u64, checksum_type: ChecksumType) -> Result<()> {
        if data.len() < HEADER_SIZE {
            return Err(BtrfsError::MalformedTreeBlock { logical });
        }
        if !checksum_type.verify(&data[..32], &data[32..]) {
            return Err(BtrfsError::InvalidChecksum {
                structure: "tree block",
                logical,
            });
        }
        Ok(())
    }

    /// Validates all of a block that [`verify`](Self::verify) accepted.
    pub(crate) fn parse_verified(
        data: &[u8],
        logical: u64,
        expected_level: u8,
        tree_uuids: &[[u8; 16]],
        sector_size: u32,
    ) -> Result<Self> {
        let malformed = BtrfsError::MalformedTreeBlock { logical };
        let Ok(raw) = RawTreeHeader::ref_from_bytes(&data[..HEADER_SIZE]) else {
            return Err(malformed);
        };
        if !tree_uuids.contains(&raw.fsid)
            || raw.logical.get() != logical
            || raw.level != expected_level
            || expected_level >= MAX_TREE_LEVEL
            || raw.flags.get() & HEADER_FLAG_WRITTEN == 0
            || raw.owner.get() == 0
        {
            return Err(malformed);
        }
        let header = Self {
            logical,
            generation: raw.generation.get(),
            owner: raw.owner.get(),
            level: expected_level,
            count: usize::try_from(raw.item_count.get())
                .map_err(|_| BtrfsError::IntegerOverflow)?,
        };
        if expected_level == 0 {
            if header.count == 0 && requires_nonempty_leaf(header.owner) {
                return Err(malformed);
            }
            header.validate_leaf(data)?;
        } else {
            header.validate_node(data, sector_size)?;
        }
        Ok(header)
    }

    const fn malformed(&self) -> BtrfsError {
        BtrfsError::MalformedTreeBlock {
            logical: self.logical,
        }
    }

    /// The end of the table of `entry_size` records after the header.
    fn table_end(&self, data: &[u8], entry_size: usize) -> Result<usize> {
        let end = self
            .count
            .checked_mul(entry_size)
            .and_then(|size| HEADER_SIZE.checked_add(size))
            .ok_or(BtrfsError::IntegerOverflow)?;
        if end > data.len() {
            return Err(self.malformed());
        }
        Ok(end)
    }

    fn validate_leaf(&self, data: &[u8]) -> Result<()> {
        let table_end = self.table_end(data, LEAF_ITEM_SIZE)?;
        let mut expected_data_end = data.len() - HEADER_SIZE;
        let mut previous = None;
        for index in 0..self.count {
            let raw = leaf_item(data, index).ok_or_else(|| self.malformed())?;
            let offset =
                usize::try_from(raw.data_offset.get()).map_err(|_| BtrfsError::IntegerOverflow)?;
            let size =
                usize::try_from(raw.data_size.get()).map_err(|_| BtrfsError::IntegerOverflow)?;
            let end = offset
                .checked_add(size)
                .ok_or(BtrfsError::IntegerOverflow)?;
            // The data of the items is packed from the end of the block.
            if end != expected_data_end || offset < table_end - HEADER_SIZE {
                return Err(self.malformed());
            }
            expected_data_end = offset;
            self.validate_order(&mut previous, raw.key.to_disk_key())?;
        }
        Ok(())
    }

    fn validate_node(&self, data: &[u8], sector_size: u32) -> Result<()> {
        self.table_end(data, NODE_POINTER_SIZE)?;
        if self.count == 0 {
            return Err(self.malformed());
        }
        let mut previous = None;
        for index in 0..self.count {
            let raw = node_pointer(data, index).ok_or_else(|| self.malformed())?;
            let logical = raw.logical.get();
            if logical == 0 || !logical.is_multiple_of(u64::from(sector_size)) {
                return Err(self.malformed());
            }
            self.validate_order(&mut previous, raw.key.to_disk_key())?;
        }
        Ok(())
    }

    fn validate_order(&self, previous: &mut Option<DiskKey>, key: DiskKey) -> Result<()> {
        if previous.is_some_and(|previous| previous >= key) {
            return Err(self.malformed());
        }
        *previous = Some(key);
        Ok(())
    }

    /// The key of the first record of the block that this header describes.
    pub(crate) fn first_key(&self, data: &[u8]) -> Option<DiskKey> {
        if self.count == 0 {
            return None;
        }
        // Each record starts with its key.
        let bytes = data.get(HEADER_SIZE..HEADER_SIZE + size_of::<RawDiskKey>())?;
        RawDiskKey::ref_from_bytes(bytes)
            .ok()
            .map(|key| key.to_disk_key())
    }
}

impl TreeBlock {
    /// Joins a header and the bytes that it was made from.
    pub(crate) const fn new(header: BlockHeader, data: Vec<u8>) -> Self {
        Self { header, data }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn parse(
        data: &[u8],
        logical: u64,
        expected_level: u8,
        tree_uuid: &[u8; 16],
        checksum_type: ChecksumType,
        sector_size: u32,
    ) -> Result<Self> {
        let header = BlockHeader::parse(
            data,
            logical,
            expected_level,
            core::slice::from_ref(tree_uuid),
            checksum_type,
            sector_size,
        )?;
        Ok(Self::new(header, try_to_vec(data)?))
    }

    /// Gives the buffer back, for the next block.
    pub(crate) fn into_data(self) -> Vec<u8> {
        self.data
    }

    pub(crate) const fn is_leaf(&self) -> bool {
        self.header.level == 0
    }

    /// The items of a leaf. A node has none.
    pub(crate) fn items(&self) -> impl DoubleEndedIterator<Item = ItemRef<'_>> {
        let count = if self.is_leaf() { self.header.count } else { 0 };
        (0..count).filter_map(|index| {
            let raw = leaf_item(&self.data, index)?;
            let start = HEADER_SIZE + usize::try_from(raw.data_offset.get()).ok()?;
            let size = usize::try_from(raw.data_size.get()).ok()?;
            Some(ItemRef {
                key: raw.key.to_disk_key(),
                data: self.data.get(start..)?.get(..size)?,
            })
        })
    }

    /// The children of a node, with their first keys. A leaf has none.
    pub(crate) fn children(&self) -> impl DoubleEndedIterator<Item = (DiskKey, BlockPointer)> {
        let level = self.header.level.saturating_sub(1);
        let count = if self.is_leaf() { 0 } else { self.header.count };
        (0..count).filter_map(move |index| {
            let raw = node_pointer(&self.data, index)?;
            let key = raw.key.to_disk_key();
            Some((
                key,
                BlockPointer {
                    logical: raw.logical.get(),
                    level,
                    generation: Some(raw.generation.get()),
                    first_key: Some(key),
                },
            ))
        })
    }

    /// Adds the items from `start` to `end` to `items`, and the children that can
    /// hold such items to `pending`.
    // Not inline, so its iterators are not on the stack while a walk reads a block.
    #[inline(never)]
    pub(crate) fn collect_range(
        &self,
        start: &DiskKey,
        end: &DiskKey,
        items: &mut Vec<TreeItem>,
        pending: &mut Vec<BlockPointer>,
    ) -> Result<()> {
        for item in self.items() {
            if item.key >= *start && item.key <= *end {
                try_push(items, item.to_item()?)?;
            }
        }
        for child in self.children_in(*start, *end) {
            try_push(pending, child)?;
        }
        Ok(())
    }

    /// Looks for the item with the largest key that is not after `target`.
    #[inline(never)]
    pub(crate) fn find_predecessor(&self, target: &DiskKey) -> Result<Predecessor> {
        if let Some((_, child)) = self.children().rev().find(|(key, _)| key <= target) {
            return Ok(Predecessor::Below(child));
        }
        let item = self.items().rev().find(|item| item.key <= *target);
        Ok(Predecessor::Found(item.map(ItemRef::to_item).transpose()?))
    }

    /// The children that can hold a key from `start` to `end`.
    ///
    /// The last one comes first, so a stack of blocks gives them in order.
    pub(crate) fn children_in(
        &self,
        start: DiskKey,
        end: DiskKey,
    ) -> impl Iterator<Item = BlockPointer> {
        let mut next = None;
        self.children()
            .rev()
            .filter(move |(key, _)| {
                let ends_before = next.is_some_and(|next| next <= start);
                next = Some(*key);
                *key <= end && !ends_before
            })
            .map(|(_, pointer)| pointer)
    }
}

fn leaf_item(data: &[u8], index: usize) -> Option<&RawLeafItem> {
    record(data, index, LEAF_ITEM_SIZE)
}

fn node_pointer(data: &[u8], index: usize) -> Option<&RawNodePointer> {
    record(data, index, NODE_POINTER_SIZE)
}

fn record<T: FromBytes + Immutable + KnownLayout + Unaligned>(
    data: &[u8],
    index: usize,
    size: usize,
) -> Option<&T> {
    let bytes = slice(data, item_position(index, size).ok()?, size).ok()?;
    T::ref_from_bytes(bytes).ok()
}

const fn requires_nonempty_leaf(owner: u64) -> bool {
    matches!(
        owner,
        ROOT_TREE_OBJECT_ID
            | EXTENT_TREE_OBJECT_ID
            | CHUNK_TREE_OBJECT_ID
            | DEVICE_TREE_OBJECT_ID
            | FS_TREE_OBJECT_ID
    )
}

fn item_position(index: usize, item_size: usize) -> Result<usize> {
    index
        .checked_mul(item_size)
        .and_then(|offset| HEADER_SIZE.checked_add(offset))
        .ok_or(BtrfsError::IntegerOverflow)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn parse_self_describing(
    data: &[u8],
    checksum_type: ChecksumType,
    sector_size: u32,
) -> Result<TreeBlock> {
    let header = RawTreeHeader::ref_from_bytes(
        data.get(..HEADER_SIZE)
            .ok_or(BtrfsError::MalformedTreeBlock { logical: 0 })?,
    )
    .map_err(|_| BtrfsError::MalformedTreeBlock { logical: 0 })?;
    TreeBlock::parse(
        data,
        header.logical.get(),
        header.level,
        &header.fsid,
        checksum_type,
        sector_size,
    )
}

#[cfg(feature = "fuzzing")]
pub(crate) fn recompute_checksum(data: &mut [u8], checksum_type: ChecksumType) -> bool {
    if data.len() < HEADER_SIZE {
        return false;
    }
    let checksum = checksum_type.compute(&data[32..]);
    let Ok(header) = RawTreeHeader::mut_from_bytes(&mut data[..HEADER_SIZE]) else {
        return false;
    };
    header.checksum = checksum;
    true
}

#[cfg(feature = "fuzzing")]
pub(crate) fn canonical_leaf(checksum_type: ChecksumType) -> Vec<u8> {
    const NODE_SIZE: usize = 4096;
    const PAYLOAD: &[u8] = b"data";
    let logical = 0x10_0000;
    let mut data = alloc::vec![0_u8; NODE_SIZE];
    let header = RawTreeHeader {
        checksum: [0; 32],
        fsid: [0x5a; 16],
        logical: U64::new(logical),
        flags: U64::new(HEADER_FLAG_WRITTEN),
        _chunk_tree_uuid: [0; 16],
        generation: U64::new(1),
        owner: U64::new(FS_TREE_OBJECT_ID),
        item_count: U32::new(1),
        level: 0,
    };
    data[..HEADER_SIZE].copy_from_slice(header.as_bytes());

    let relative_offset = NODE_SIZE - HEADER_SIZE - PAYLOAD.len();
    let item = RawLeafItem {
        key: DiskKey {
            object_id: 256,
            item_type: 250,
            offset: 0,
        }
        .into(),
        data_offset: U32::new(u32::try_from(relative_offset).expect("canonical node fits u32")),
        data_size: U32::new(u32::try_from(PAYLOAD.len()).expect("canonical payload fits u32")),
    };
    data[HEADER_SIZE..HEADER_SIZE + LEAF_ITEM_SIZE].copy_from_slice(item.as_bytes());
    data[NODE_SIZE - PAYLOAD.len()..].copy_from_slice(PAYLOAD);
    let recomputed = recompute_checksum(&mut data, checksum_type);
    debug_assert!(recomputed);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE_SIZE: usize = 4096;
    const UUID: [u8; 16] = [0x5a; 16];

    fn header(data: &mut [u8], logical: u64, items: u32, level: u8) {
        let header = RawTreeHeader {
            checksum: [0; 32],
            fsid: UUID,
            logical: U64::new(logical),
            flags: U64::new(HEADER_FLAG_WRITTEN),
            _chunk_tree_uuid: [0; 16],
            generation: U64::new(7),
            owner: U64::new(5),
            item_count: U32::new(items),
            level,
        };
        data[..HEADER_SIZE].copy_from_slice(header.as_bytes());
    }

    fn write_item(data: &mut [u8], index: usize, key: DiskKey, offset: u32, size: u32) {
        let item = RawLeafItem {
            key: key.into(),
            data_offset: U32::new(offset),
            data_size: U32::new(size),
        };
        let position = item_position(index, LEAF_ITEM_SIZE).expect("item position");
        data[position..position + LEAF_ITEM_SIZE].copy_from_slice(item.as_bytes());
    }

    fn write_pointer(data: &mut [u8], index: usize, key: DiskKey, logical: u64, generation: u64) {
        let pointer = RawNodePointer {
            key: key.into(),
            logical: U64::new(logical),
            generation: U64::new(generation),
        };
        let position = item_position(index, NODE_POINTER_SIZE).expect("pointer position");
        data[position..position + NODE_POINTER_SIZE].copy_from_slice(pointer.as_bytes());
    }

    fn checksum(data: &mut [u8]) {
        let digest = ChecksumType::Crc32c.compute(&data[32..]);
        data[..32].copy_from_slice(&digest);
    }

    #[test]
    fn parses_leaf_items_and_owned_data() {
        let logical = 0x20_0000;
        let mut data = alloc::vec![0_u8; NODE_SIZE];
        header(&mut data, logical, 2, 0);
        let first = DiskKey {
            object_id: 256,
            item_type: 1,
            offset: 0,
        };
        let second = DiskKey {
            object_id: 256,
            item_type: 108,
            offset: 0,
        };
        write_item(&mut data, 0, first, 3991, 4);
        write_item(&mut data, 1, second, 3988, 3);
        data[4092..4096].copy_from_slice(b"meta");
        data[4089..4092].copy_from_slice(b"abc");
        checksum(&mut data);

        let block = TreeBlock::parse(&data, logical, 0, &UUID, ChecksumType::Crc32c, 4096)
            .expect("valid leaf");
        let items: Vec<_> = block.items().collect();
        assert_eq!(items[0].key, first);
        assert_eq!(items[0].data, b"meta");
        assert_eq!(items[1].key, second);
        assert_eq!(items[1].data, b"abc");
    }

    #[test]
    fn rejects_unsorted_leaf_keys() {
        let logical = 0x20_0000;
        let mut data = alloc::vec![0_u8; NODE_SIZE];
        header(&mut data, logical, 2, 0);
        let later = DiskKey {
            object_id: 300,
            item_type: 1,
            offset: 0,
        };
        let earlier = DiskKey {
            object_id: 200,
            item_type: 1,
            offset: 0,
        };
        write_item(&mut data, 0, later, 3994, 1);
        write_item(&mut data, 1, earlier, 3993, 1);
        checksum(&mut data);

        assert!(matches!(
            TreeBlock::parse(&data, logical, 0, &UUID, ChecksumType::Crc32c, 4096),
            Err(BtrfsError::MalformedTreeBlock { .. })
        ));
    }

    #[test]
    fn checksum_covers_every_byte_after_header_checksum() {
        let logical = 0x20_0000;
        let mut data = alloc::vec![0_u8; NODE_SIZE];
        header(&mut data, logical, 0, 0);
        checksum(&mut data);
        data[NODE_SIZE - 1] ^= 1;

        assert!(matches!(
            TreeBlock::parse(&data, logical, 0, &UUID, ChecksumType::Crc32c, 4096),
            Err(BtrfsError::InvalidChecksum { .. })
        ));
    }

    #[test]
    fn rejects_leaf_payload_holes_and_unwritten_blocks() {
        let logical = 0x20_0000;
        let mut data = alloc::vec![0_u8; NODE_SIZE];
        header(&mut data, logical, 1, 0);
        let key = DiskKey {
            object_id: 256,
            item_type: 1,
            offset: 0,
        };
        write_item(&mut data, 0, key, 3990, 4);
        checksum(&mut data);
        assert!(matches!(
            TreeBlock::parse(&data, logical, 0, &UUID, ChecksumType::Crc32c, 4096),
            Err(BtrfsError::MalformedTreeBlock { .. })
        ));

        header(&mut data, logical, 0, 0);
        let header = RawTreeHeader::mut_from_bytes(&mut data[..HEADER_SIZE]).expect("tree header");
        header.flags = U64::new(0);
        checksum(&mut data);
        assert!(matches!(
            TreeBlock::parse(&data, logical, 0, &UUID, ChecksumType::Crc32c, 4096),
            Err(BtrfsError::MalformedTreeBlock { .. })
        ));
    }

    #[test]
    fn rejects_unaligned_node_pointers() {
        let logical = 0x20_0000;
        let mut data = alloc::vec![0_u8; NODE_SIZE];
        header(&mut data, logical, 1, 1);
        let key = DiskKey {
            object_id: 256,
            item_type: 1,
            offset: 0,
        };
        write_pointer(&mut data, 0, key, 0x30_0001, 7);
        checksum(&mut data);

        assert!(matches!(
            TreeBlock::parse(&data, logical, 1, &UUID, ChecksumType::Crc32c, 4096),
            Err(BtrfsError::MalformedTreeBlock { .. })
        ));
    }
}
