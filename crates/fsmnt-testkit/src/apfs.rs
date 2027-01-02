//! A small APFS container with one volume.

/// The length of a block.
const BLOCK: usize = 4096;
/// The first byte after the header of a B-tree node.
const NODE_DATA: usize = 56;
/// The `btree_info_t` at the end of a root node.
const NODE_INFO: usize = 40;
/// The flags of a node that is the root and a leaf.
const ROOT_LEAF: u16 = 0x0003;
/// The flag of a node whose keys and values have a fixed length.
const FIXED: u16 = 0x0004;

// The types of the records in the catalog.
const INODE: u64 = 3;
const FILE_EXTENT: u64 = 8;
const DIRECTORY_RECORD: u64 = 9;

// The identifiers of the objects.
const TRANSACTION: u64 = 7;
const VOLUME: u64 = 100;
const CATALOG: u64 = 200;
const ROOT_PARENT: u64 = 1;
const ROOT: u64 = 2;
const DIRECTORY: u64 = 16;
const FILE: u64 = 17;

/// The first block of the content. The blocks before it hold the metadata.
const CONTENT: u64 = 8;

type Record = (Vec<u8>, Vec<u8>);

/// Returns an APFS container. Its volume has the directory `docs`, which holds the
/// file `numbers.txt` with `content`.
///
/// # Panics
///
/// Panics if `content` does not fit in the address space.
#[must_use]
pub fn image(content: &[u8]) -> Vec<u8> {
    let length = content.len().next_multiple_of(BLOCK);
    let blocks = CONTENT + (length / BLOCK) as u64;
    let mut image = [
        container_superblock(blocks),
        // The checkpoint area, with its one superblock.
        container_superblock(blocks),
        object_map(3),
        object_map_tree(VOLUME, 4),
        volume_superblock(),
        object_map(6),
        object_map_tree(CATALOG, 7),
        catalog(content.len() as u64, length as u64),
    ]
    .concat();
    image.extend(content);
    image.resize(image.len().next_multiple_of(BLOCK), 0);
    image
}

fn container_superblock(blocks: u64) -> Vec<u8> {
    let mut block = object(0x8000_0001);
    put(&mut block, 0x20, b"NXSB");
    put(&mut block, 0x24, &(BLOCK as u64).to_le_bytes()[..4]);
    put(&mut block, 0x28, &blocks.to_le_bytes());
    put(&mut block, 0x48, &[0x42; 16]); // nx_uuid
    put(&mut block, 0x68, &1_u32.to_le_bytes()); // nx_xp_desc_blocks
    put(&mut block, 0x70, &1_u64.to_le_bytes()); // nx_xp_desc_base
    put(&mut block, 0x8C, &1_u32.to_le_bytes()); // nx_xp_desc_len
    put(&mut block, 0xA0, &2_u64.to_le_bytes()); // nx_omap_oid
    put(&mut block, 0xB4, &1_u32.to_le_bytes()); // nx_max_file_systems
    put(&mut block, 0xB8, &VOLUME.to_le_bytes());
    seal(block)
}

fn volume_superblock() -> Vec<u8> {
    let mut block = object(0x0000_000D);
    put(&mut block, 0x20, b"APSB");
    put(&mut block, 0x80, &5_u64.to_le_bytes()); // apfs_omap_oid
    put(&mut block, 0x88, &CATALOG.to_le_bytes()); // apfs_root_tree_oid
    put(&mut block, 0xF0, &[0x24; 16]); // apfs_vol_uuid
    put(&mut block, 0x108, &1_u64.to_le_bytes()); // apfs_fs_flags: not encrypted
    put(&mut block, 0x2C0, b"Testkit"); // apfs_volname
    seal(block)
}

/// Returns an object map whose tree is in the block `tree`.
fn object_map(tree: u64) -> Vec<u8> {
    let mut block = object(0x4000_000B);
    put(&mut block, 0x30, &tree.to_le_bytes());
    seal(block)
}

/// Returns the tree of an object map that has only `object`.
fn object_map_tree(object: u64, address: u64) -> Vec<u8> {
    let key = [object, TRANSACTION].map(u64::to_le_bytes).concat();
    // The high half of the first word is the size.
    let value = [(BLOCK as u64) << 32, address];
    node(FIXED, &[(key, value.map(u64::to_le_bytes).concat())])
}

fn catalog(size: u64, allocated: u64) -> Vec<u8> {
    let stream = [size, allocated, 0, 0, 0].map(u64::to_le_bytes).concat();
    // One extended field with 40 bytes, the data stream.
    let mut field = vec![1, 0, 44, 0, 8, 0x20, 40, 0];
    field.extend(stream);

    let mut extent_key = key(FILE_EXTENT, FILE);
    extent_key.extend([0; 8]);
    let extent = [allocated, CONTENT, 0].map(u64::to_le_bytes).concat();
    node(
        0,
        &[
            (key(INODE, ROOT), inode(ROOT_PARENT, ROOT, 0o040_755, &[])),
            directory_record(ROOT, "docs", DIRECTORY, 4),
            (
                key(INODE, DIRECTORY),
                inode(ROOT, DIRECTORY, 0o040_755, &[]),
            ),
            directory_record(DIRECTORY, "numbers.txt", FILE, 8),
            (key(INODE, FILE), inode(DIRECTORY, FILE, 0o100_644, &field)),
            (extent_key, extent),
        ],
    )
}

/// Returns the start of the key of a catalog record.
fn key(kind: u64, object: u64) -> Vec<u8> {
    (kind << 60 | object).to_le_bytes().to_vec()
}

fn inode(parent: u64, object: u64, mode: u16, fields: &[u8]) -> Vec<u8> {
    let mut value = vec![0; 92];
    put(&mut value, 0, &parent.to_le_bytes());
    put(&mut value, 8, &object.to_le_bytes()); // private_id
    put(&mut value, 56, &1_u32.to_le_bytes()); // nchildren or nlink
    put(&mut value, 80, &mode.to_le_bytes());
    value.extend(fields);
    value
}

fn directory_record(directory: u64, name: &str, child: u64, kind: u16) -> Record {
    let mut key = key(DIRECTORY_RECORD, directory);
    key.extend(word(name.len() + 1));
    key.extend(name.as_bytes());
    key.push(0);
    let mut value = vec![0; 18];
    put(&mut value, 0, &child.to_le_bytes());
    put(&mut value, 16, &kind.to_le_bytes());
    (key, value)
}

/// Returns a tree that has only its root. The records are in the order of their
/// keys.
fn node(flags: u16, records: &[Record]) -> Vec<u8> {
    let fixed = flags & FIXED != 0;
    let entry = if fixed { 4 } else { 8 };
    let keys = NODE_DATA + records.len() * entry;
    let info = BLOCK - NODE_INFO;

    let mut block = object(0x4000_0002);
    put(&mut block, 0x20, &(flags | ROOT_LEAF).to_le_bytes());
    put(&mut block, 0x24, &word(records.len()));
    put(&mut block, 0x2A, &word(keys - NODE_DATA));
    let (mut key_end, mut value_end) = (0, 0);
    for (index, (key, value)) in records.iter().enumerate() {
        put(&mut block, keys + key_end, key);
        value_end += value.len();
        put(&mut block, info - value_end, value);
        let place = if fixed {
            [key_end, value_end].map(word).concat()
        } else {
            let places = [key_end, key.len(), value_end, value.len()];
            places.map(word).concat()
        };
        put(&mut block, NODE_DATA + index * entry, &place);
        key_end += key.len();
    }
    put(&mut block, info + 4, &(BLOCK as u64).to_le_bytes()[..4]);
    if fixed {
        put(&mut block, info + 8, &16_u32.to_le_bytes());
        put(&mut block, info + 12, &16_u32.to_le_bytes());
    }
    seal(block)
}

/// Returns a block with the header of an object.
fn object(kind: u32) -> Vec<u8> {
    let mut block = vec![0; BLOCK];
    put(&mut block, 0x10, &TRANSACTION.to_le_bytes());
    put(&mut block, 0x18, &kind.to_le_bytes());
    block
}

/// Writes the Fletcher-64 checksum of a block.
fn seal(mut block: Vec<u8>) -> Vec<u8> {
    const MODULUS: u64 = 0xFFFF_FFFF;
    let (mut first, mut second) = (0, 0);
    for bytes in block[8..].as_chunks::<4>().0 {
        first = (first + u64::from(u32::from_le_bytes(*bytes))) % MODULUS;
        second = (second + first) % MODULUS;
    }
    let low = MODULUS - (first + second) % MODULUS;
    let high = MODULUS - (first + low) % MODULUS;
    put(&mut block, 0, &(high << 32 | low).to_le_bytes());
    block
}

fn word(value: usize) -> [u8; 2] {
    u16::try_from(value)
        .expect("a value of a node fits 16 bits")
        .to_le_bytes()
}

fn put(block: &mut [u8], offset: usize, bytes: &[u8]) {
    block[offset..offset + bytes.len()].copy_from_slice(bytes);
}
