//! Builders for the synthetic volume images of the unit tests.

use alloc::vec;
use alloc::vec::Vec;

use crate::btree::{BTN_DATA_OFFSET, BTREE_INFO_SIZE};
use crate::catalog::Catalog;
use crate::checksum::fletcher64;
use crate::object::OBJ_PHYSICAL;
use crate::omap::Omap;
use crate::types::{Oid, Xid};

pub(crate) const BLK: usize = 4096;
const BLOCK_SIZE: u32 = 4096;

fn put_u16(block: &mut [u8], offset: usize, value: usize) {
    let value = u16::try_from(value).expect("the test fixture value fits in u16");
    block[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Builds the header of a B-tree node with `count` records and a table of
/// contents of `toc_len` bytes.
fn node(flags: u16, count: usize, toc_len: usize) -> Vec<u8> {
    let mut b = vec![0u8; BLK];
    b[0x20..0x22].copy_from_slice(&flags.to_le_bytes());
    let count = u32::try_from(count).expect("the test fixture value fits in u32");
    b[0x24..0x28].copy_from_slice(&count.to_le_bytes()); // btn_nkeys
    put_u16(&mut b, 0x2A, toc_len); // table_space.len
    b
}

/// Builds a root+leaf node with 16-byte keys and 16-byte values.
fn fixed_leaf(records: impl ExactSizeIterator<Item = ([u8; 16], [u8; 16])>) -> Vec<u8> {
    let toc_len = records.len() * 4;
    let mut b = node(0x0007, records.len(), toc_len); // ROOT|LEAF|FIXED
    let info = BLK - BTREE_INFO_SIZE;
    for (i, (key, value)) in records.enumerate() {
        let toc = BTN_DATA_OFFSET + i * 4;
        put_u16(&mut b, toc, i * 16);
        put_u16(&mut b, toc + 2, (i + 1) * 16);
        let ks = BTN_DATA_OFFSET + toc_len + i * 16;
        b[ks..ks + 16].copy_from_slice(&key);
        let vs = info - (i + 1) * 16;
        b[vs..vs + 16].copy_from_slice(&value);
    }
    b[info + 4..info + 8].copy_from_slice(&BLOCK_SIZE.to_le_bytes()); // bt_node_size
    b[info + 8..info + 12].copy_from_slice(&16u32.to_le_bytes()); // bt_key_size
    b[info + 12..info + 16].copy_from_slice(&16u32.to_le_bytes()); // bt_val_size
    b
}

/// Joins two little-endian `u64` values.
fn pair(first: u64, second: u64) -> [u8; 16] {
    (u128::from(first) | (u128::from(second) << 64)).to_le_bytes()
}

/// Builds an `omap_phys_t` block whose mapping tree is at `tree_oid`.
pub(crate) fn omap_phys(tree_oid: u64) -> Vec<u8> {
    let mut b = vec![0u8; BLK];
    b[0x18..0x1C].copy_from_slice(&(OBJ_PHYSICAL | 0x0B).to_le_bytes()); // OMAP
    b[0x30..0x38].copy_from_slice(&tree_oid.to_le_bytes()); // om_tree_oid
    b
}

/// Builds a single root+leaf object-map B-tree node.
///
/// `entries` is `(oid, xid, val_flags, val_size, paddr)`, pre-sorted by
/// `(oid, xid)`.
pub(crate) fn omap_tree_block(entries: &[(u64, u64, u32, u32, u64)]) -> Vec<u8> {
    fixed_leaf(entries.iter().map(|&(oid, xid, flags, size, paddr)| {
        let flags_and_size = u64::from(flags) | (u64::from(size) << 32);
        (pair(oid, xid), pair(flags_and_size, paddr))
    }))
}

/// Builds an object-map B-tree from `(oid, xid, paddr)` entries.
pub(crate) fn omap_tree_of(entries: &[(u64, u64, u64)]) -> Vec<u8> {
    let entries: Vec<_> = entries
        .iter()
        .map(|&(oid, xid, paddr)| (oid, xid, 0, BLOCK_SIZE, paddr))
        .collect();
    omap_tree_block(&entries)
}

/// Builds an object-map B-tree that maps one oid at transaction 1.
pub(crate) fn omap_tree(node_oid: u64, node_paddr: u64) -> Vec<u8> {
    omap_tree_of(&[(node_oid, 1, node_paddr)])
}

/// Builds a file-extent tree node from
/// `(private_id, logical_addr, length, phys_block_num)` records.
pub(crate) fn fext_leaf(records: &[(u64, u64, u64, u64)]) -> Vec<u8> {
    let mut b = fixed_leaf(
        records
            .iter()
            .map(|&(id, logical, length, phys)| (pair(id, logical), pair(length, phys))),
    );
    let csum = fletcher64(&b[8..]);
    b[..8].copy_from_slice(&csum.to_le_bytes());
    b
}

/// Builds a variable-kv root+leaf catalog node from `(key, value)` pairs.
pub(crate) fn catalog_leaf(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    catalog_node(records, 0x0003) // ROOT | LEAF
}

/// Builds a variable-kv catalog node with the given `btn_flags`.
pub(crate) fn catalog_node(records: &[(Vec<u8>, Vec<u8>)], flags: u16) -> Vec<u8> {
    let toc_len = records.len() * 8; // kvloc entries
    let mut b = node(flags, records.len(), toc_len);
    let key_area = BTN_DATA_OFFSET + toc_len;
    // A root node reserves a btree_info trailer; the value area ends
    // before it. A non-root node's value area runs to the block end.
    let value_end = if flags & 0x0001 != 0 {
        BLK - BTREE_INFO_SIZE
    } else {
        BLK
    };
    let (mut key_cursor, mut val_cursor) = (0, 0);
    for (i, (key, value)) in records.iter().enumerate() {
        let toc = BTN_DATA_OFFSET + i * 8;
        val_cursor += value.len();
        put_u16(&mut b, toc, key_cursor);
        put_u16(&mut b, toc + 2, key.len());
        put_u16(&mut b, toc + 4, val_cursor);
        put_u16(&mut b, toc + 6, value.len());

        let ks = key_area + key_cursor;
        b[ks..ks + key.len()].copy_from_slice(key);
        let vs = value_end - val_cursor;
        b[vs..vs + value.len()].copy_from_slice(value);
        key_cursor += key.len();
    }
    b
}

/// Builds an image whose object map (blocks 0 and 1) resolves `root_oid` to
/// `leaf` in block 2.
pub(crate) fn volume_image(root_oid: u64, leaf: Vec<u8>) -> Vec<u8> {
    let mut image = omap_phys(1);
    image.extend(omap_tree(root_oid, 2));
    image.extend(leaf);
    image
}

/// Opens the tree `root_oid` through the object map in block 0 of `image`.
pub(crate) fn catalog_at(image: &[u8], root_oid: u64) -> Catalog {
    let omap = Omap::parse(&image[..BLK]).expect("the test object map is valid");
    Catalog::new(Oid(root_oid), omap, BLOCK_SIZE, Xid(1))
}
