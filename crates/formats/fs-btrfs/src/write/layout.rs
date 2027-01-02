//! Changes the bytes of one tree block.
//!
//! The block was checked when it came from a device, and only this module changes
//! it. So each offset in it is valid.

use fsmnt_parser_core::bytes::{le_u32, le_u64};

use crate::DiskKey;

/// The length of the header of a block.
pub(super) const HEADER: usize = 101;
/// The length of the key, the offset and the size of an item in a leaf.
pub(super) const ITEM: usize = 25;
/// The length of a pointer in a node.
pub(super) const POINTER: usize = 33;
const KEY: usize = 17;

/// The offsets in the header.
const FSID: usize = 0x20;
const LOGICAL: usize = 0x30;
const FLAGS: usize = 0x38;
const CHUNK_TREE_UUID: usize = 0x40;
const GENERATION: usize = 0x50;
const OWNER: usize = 0x58;
const COUNT: usize = 0x60;
const LEVEL: usize = 0x64;

/// The block is on the disk, and its references have the present format.
const FLAGS_VALUE: u64 = 1 | 1 << 56;

/// The header of a new block.
#[derive(Clone, Copy)]
pub(super) struct Header {
    pub(super) logical: u64,
    pub(super) generation: u64,
    pub(super) owner: u64,
}

fn put(block: &mut [u8], offset: usize, value: &[u8]) {
    block[offset..offset + value.len()].copy_from_slice(value);
}

/// A number in a block. All of them are smaller than 64 KiB.
fn number(block: &[u8], offset: usize) -> usize {
    le_u32(block, offset) as usize
}

fn put_number(block: &mut [u8], offset: usize, value: usize) {
    let value = u32::try_from(value).expect("an offset in a block fits in 32 bits");
    put(block, offset, &value.to_le_bytes());
}

pub(super) fn set_header(block: &mut [u8], header: Header) {
    put(block, LOGICAL, &header.logical.to_le_bytes());
    put(block, FLAGS, &FLAGS_VALUE.to_le_bytes());
    put(block, GENERATION, &header.generation.to_le_bytes());
    put(block, OWNER, &header.owner.to_le_bytes());
}

/// Makes an empty block. `block` has zeros.
pub(super) fn format(block: &mut [u8], fsid: &[u8; 16], chunk_tree_uuid: &[u8; 16], level: u8) {
    put(block, FSID, fsid);
    put(block, CHUNK_TREE_UUID, chunk_tree_uuid);
    block[LEVEL] = level;
}

pub(super) fn chunk_tree_uuid(block: &[u8]) -> [u8; 16] {
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&block[CHUNK_TREE_UUID..CHUNK_TREE_UUID + 16]);
    uuid
}

/// Whether the references of the block have the format from before Linux 2.6.31.
pub(super) fn has_old_references(block: &[u8]) -> bool {
    block[FLAGS + 7] == 0
}

pub(super) fn logical(block: &[u8]) -> u64 {
    le_u64(block, LOGICAL)
}

pub(super) fn generation(block: &[u8]) -> u64 {
    le_u64(block, GENERATION)
}

pub(super) fn owner(block: &[u8]) -> u64 {
    le_u64(block, OWNER)
}

pub(super) fn level(block: &[u8]) -> u8 {
    block[LEVEL]
}

pub(super) fn count(block: &[u8]) -> usize {
    number(block, COUNT)
}

fn set_count(block: &mut [u8], count: usize) {
    put_number(block, COUNT, count);
}

/// The length of a record in the table after the header.
fn stride(block: &[u8]) -> usize {
    if level(block) == 0 { ITEM } else { POINTER }
}

const fn place(slot: usize, stride: usize) -> usize {
    HEADER + slot * stride
}

fn read_key(block: &[u8], at: usize) -> DiskKey {
    DiskKey {
        object_id: le_u64(block, at),
        item_type: block[at + 8],
        offset: le_u64(block, at + 9),
    }
}

/// The key of a record of a leaf or of a node.
pub(super) fn key(block: &[u8], slot: usize) -> DiskKey {
    read_key(block, place(slot, stride(block)))
}

pub(super) fn set_key(block: &mut [u8], slot: usize, key: DiskKey) {
    let at = place(slot, stride(block));
    block[at..at + KEY].copy_from_slice(&key_bytes(key));
}

pub(super) fn key_bytes(key: DiskKey) -> [u8; KEY] {
    let mut bytes = [0; KEY];
    bytes[..8].copy_from_slice(&key.object_id.to_le_bytes());
    bytes[8] = key.item_type;
    bytes[9..].copy_from_slice(&key.offset.to_le_bytes());
    bytes
}

/// Finds a key: its slot, or the slot where it would be.
pub(super) fn find(block: &[u8], wanted: DiskKey) -> Result<usize, usize> {
    let stride = stride(block);
    let (mut low, mut high) = (0, count(block));
    while low < high {
        let middle = low.midpoint(high);
        match read_key(block, place(middle, stride)).cmp(&wanted) {
            core::cmp::Ordering::Less => low = middle + 1,
            core::cmp::Ordering::Equal => return Ok(middle),
            core::cmp::Ordering::Greater => high = middle,
        }
    }
    Err(low)
}

/// The slot of the child that can have a key.
pub(super) fn child_slot(block: &[u8], wanted: DiskKey) -> usize {
    match find(block, wanted) {
        Ok(slot) => slot,
        Err(slot) => slot.saturating_sub(1),
    }
}

/// The bytes that a leaf has for its items.
pub(super) const fn capacity(block: &[u8]) -> usize {
    block.len() - HEADER
}

/// The number of pointers of a full node.
pub(super) const fn max_pointers(block: &[u8]) -> usize {
    (block.len() - HEADER) / POINTER
}

/// The start of the data of an item, after the header.
fn data_offset(block: &[u8], slot: usize) -> usize {
    number(block, place(slot, ITEM) + KEY)
}

pub(super) fn item_size(block: &[u8], slot: usize) -> usize {
    number(block, place(slot, ITEM) + KEY + 4)
}

fn set_data(block: &mut [u8], slot: usize, offset: usize, size: usize) {
    put_number(block, place(slot, ITEM) + KEY, offset);
    put_number(block, place(slot, ITEM) + KEY + 4, size);
}

/// The start of the data of the last of the first `count` items. The data of an item
/// is before that of the item before it.
fn data_start(block: &[u8], count: usize) -> usize {
    match count.checked_sub(1) {
        Some(last) => data_offset(block, last),
        None => capacity(block),
    }
}

/// The bytes between the table and the data of a leaf.
pub(super) fn free_space(block: &[u8]) -> usize {
    let count = count(block);
    data_start(block, count) - count * ITEM
}

/// The bytes that the items of a leaf need.
pub(super) fn used_space(block: &[u8]) -> usize {
    capacity(block) - free_space(block)
}

/// The bytes that the first `count` items of a leaf need.
pub(super) fn used_before(block: &[u8], count: usize) -> usize {
    capacity(block) - data_start(block, count) + count * ITEM
}

pub(super) fn item(block: &[u8], slot: usize) -> &[u8] {
    let start = HEADER + data_offset(block, slot);
    &block[start..start + item_size(block, slot)]
}

pub(super) fn item_mut(block: &mut [u8], slot: usize) -> &mut [u8] {
    let start = HEADER + data_offset(block, slot);
    let end = start + item_size(block, slot);
    &mut block[start..end]
}

/// Moves the data of the items from `slot` by `distance` bytes to lower offsets.
fn lower_data(block: &mut [u8], slot: usize, distance: usize) {
    let count = count(block);
    let (start, end) = (data_start(block, count), data_start(block, slot));
    block.copy_within(HEADER + start..HEADER + end, HEADER + start - distance);
    for slot in slot..count {
        let offset = data_offset(block, slot) - distance;
        put_number(block, place(slot, ITEM) + KEY, offset);
    }
}

/// Moves the data of the items from `slot` by `distance` bytes to higher offsets.
/// `end` is the end of their data.
fn raise_data(block: &mut [u8], slot: usize, end: usize, distance: usize) {
    let count = count(block);
    let start = data_start(block, count).min(end);
    block.copy_within(HEADER + start..HEADER + end, HEADER + start + distance);
    for slot in slot..count {
        let offset = data_offset(block, slot) + distance;
        put_number(block, place(slot, ITEM) + KEY, offset);
    }
}

/// Makes an item with zeros. The leaf has the space for it.
pub(super) fn insert_item(block: &mut [u8], slot: usize, key: DiskKey, size: usize) {
    let count = count(block);
    let end = data_start(block, slot);
    lower_data(block, slot, size);
    block.copy_within(place(slot, ITEM)..place(count, ITEM), place(slot + 1, ITEM));
    set_count(block, count + 1);
    set_key(block, slot, key);
    set_data(block, slot, end - size, size);
    item_mut(block, slot).fill(0);
}

pub(super) fn remove_item(block: &mut [u8], slot: usize) {
    let count = count(block);
    let (start, size) = (data_offset(block, slot), item_size(block, slot));
    raise_data(block, slot + 1, start, size);
    block.copy_within(place(slot + 1, ITEM)..place(count, ITEM), place(slot, ITEM));
    set_count(block, count - 1);
}

/// Adds `extra` zero bytes to the end of an item. The leaf has the space for them.
pub(super) fn grow_item(block: &mut [u8], slot: usize, extra: usize) {
    let size = item_size(block, slot);
    // The data of the item itself moves too, and the new bytes come after it.
    lower_data(block, slot, extra);
    let offset = data_offset(block, slot);
    set_data(block, slot, offset, size + extra);
    block[HEADER + offset + size..HEADER + offset + size + extra].fill(0);
}

/// Removes the last `less` bytes of an item.
pub(super) fn shrink_item(block: &mut [u8], slot: usize, less: usize) {
    let (offset, size) = (data_offset(block, slot), item_size(block, slot));
    raise_data(block, slot, offset + size - less, less);
    set_data(block, slot, offset + less, size - less);
}

/// Moves the records from `slot` to the empty block `right`.
pub(super) fn split(left: &mut [u8], right: &mut [u8], slot: usize) {
    let all = count(left);
    let stride = stride(left);
    let moved = all - slot;
    right[HEADER..HEADER + moved * stride]
        .copy_from_slice(&left[place(slot, stride)..place(all, stride)]);
    set_count(right, moved);
    if level(left) == 0 {
        let (start, end) = (data_start(left, all), data_start(left, slot));
        let distance = capacity(left) - end;
        right[HEADER + start + distance..].copy_from_slice(&left[HEADER + start..HEADER + end]);
        for slot in 0..moved {
            let offset = data_offset(right, slot) + distance;
            put_number(right, place(slot, ITEM) + KEY, offset);
        }
    }
    set_count(left, slot);
}

/// Adds all records of `right` to the end of `left`, which has the space for them.
pub(super) fn append(left: &mut [u8], right: &[u8]) {
    let (old, added) = (count(left), count(right));
    let stride = stride(left);
    left[place(old, stride)..place(old + added, stride)]
        .copy_from_slice(&right[HEADER..place(added, stride)]);
    if level(left) == 0 {
        let end = data_start(left, old);
        let start = data_start(right, added);
        let distance = capacity(right) - end;
        left[HEADER + start - distance..HEADER + end].copy_from_slice(&right[HEADER + start..]);
        for slot in old..old + added {
            let offset = data_offset(left, slot) - distance;
            put_number(left, place(slot, ITEM) + KEY, offset);
        }
    }
    set_count(left, old + added);
}

/// A pointer to a child: its address and its generation.
pub(super) fn pointer(block: &[u8], slot: usize) -> (u64, u64) {
    let at = place(slot, POINTER) + KEY;
    (le_u64(block, at), le_u64(block, at + 8))
}

pub(super) fn set_pointer(block: &mut [u8], slot: usize, logical: u64, generation: u64) {
    let at = place(slot, POINTER) + KEY;
    put(block, at, &logical.to_le_bytes());
    put(block, at + 8, &generation.to_le_bytes());
}

/// Adds a pointer. The node has the space for it.
pub(super) fn insert_pointer(
    block: &mut [u8],
    slot: usize,
    key: DiskKey,
    logical: u64,
    generation: u64,
) {
    let count = count(block);
    block.copy_within(
        place(slot, POINTER)..place(count, POINTER),
        place(slot + 1, POINTER),
    );
    set_count(block, count + 1);
    set_key(block, slot, key);
    set_pointer(block, slot, logical, generation);
}

pub(super) fn remove_pointer(block: &mut [u8], slot: usize) {
    let count = count(block);
    block.copy_within(
        place(slot + 1, POINTER)..place(count, POINTER),
        place(slot, POINTER),
    );
    set_count(block, count - 1);
}

#[cfg(test)]
mod tests {
    use fsmnt_testkit::Random;

    use super::*;

    const SIZE: usize = 4096;

    fn key_of(number: u64) -> DiskKey {
        DiskKey {
            object_id: number / 7,
            item_type: 1,
            offset: number,
        }
    }

    fn check(block: &[u8], expected: &[(DiskKey, Vec<u8>)]) {
        assert_eq!(count(block), expected.len());
        let mut end = capacity(block);
        for (slot, (wanted, data)) in expected.iter().enumerate() {
            assert_eq!(key(block, slot), *wanted);
            assert_eq!(item(block, slot), data);
            assert_eq!(find(block, *wanted), Ok(slot));
            end -= data.len();
            assert_eq!(data_offset(block, slot), end);
        }
        assert_eq!(free_space(block), end - expected.len() * ITEM);
    }

    /// Compares random changes of a leaf with a sorted list.
    #[test]
    fn a_leaf_has_the_items_of_the_model() {
        let mut random = Random::new(3);
        let mut block = vec![0; SIZE];
        let mut model: Vec<(DiskKey, Vec<u8>)> = Vec::new();
        for round in 0..4000 {
            let slot = random.below(model.len() + 1);
            let size = random.below(90);
            match random.below(5) {
                0 | 1 if free_space(&block) >= ITEM + size => {
                    let number = random.below(100_000) as u64;
                    if let Err(slot) = find(&block, key_of(number)) {
                        insert_item(&mut block, slot, key_of(number), size);
                        assert!(item(&block, slot).iter().all(|&byte| byte == 0));
                        item_mut(&mut block, slot).fill(number.to_le_bytes()[0]);
                        model.insert(slot, (key_of(number), vec![number.to_le_bytes()[0]; size]));
                    }
                }
                2 if slot < model.len() => {
                    remove_item(&mut block, slot);
                    model.remove(slot);
                }
                3 if slot < model.len() && free_space(&block) >= size => {
                    grow_item(&mut block, slot, size);
                    let length = model[slot].1.len();
                    model[slot].1.resize(length + size, 0);
                }
                4 if slot < model.len() => {
                    let less = size.min(model[slot].1.len());
                    shrink_item(&mut block, slot, less);
                    let length = model[slot].1.len();
                    model[slot].1.truncate(length - less);
                }
                _ => {}
            }
            check(&block, &model);
            if round % 50 == 0 {
                let middle = random.below(model.len() + 1);
                let mut right = vec![0; SIZE];
                split(&mut block, &mut right, middle);
                check(&block, &model[..middle]);
                check(&right, &model[middle..]);
                append(&mut block, &right);
                check(&block, &model);
            }
        }
    }

    #[test]
    fn a_node_keeps_the_order_of_its_pointers() {
        let mut block = vec![0; SIZE];
        block[LEVEL] = 1;
        for number in 0..100 {
            let slot = find(&block, key_of(number * 37 % 101)).unwrap_err();
            insert_pointer(&mut block, slot, key_of(number * 37 % 101), number, 9);
        }
        assert!((1..100).all(|slot| key(&block, slot - 1) < key(&block, slot)));
        let mut right = vec![0; SIZE];
        right[LEVEL] = 1;
        split(&mut block, &mut right, 40);
        assert_eq!((count(&block), count(&right)), (40, 60));
        remove_pointer(&mut block, 3);
        append(&mut block, &right);
        assert_eq!(count(&block), 99);
        assert_eq!(pointer(&block, 98).1, 9);
        assert_eq!(child_slot(&block, key_of(0)), 0);
        assert!((1..99).all(|slot| key(&block, slot - 1) < key(&block, slot)));
    }
}
