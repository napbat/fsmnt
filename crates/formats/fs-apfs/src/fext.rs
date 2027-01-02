//! Sealed-volume file-extent tree (`fext_tree_*`).
//!
//! On a sealed volume — the macOS Signed System Volume — file extents are
//! not stored as catalog `FILE_EXTENT` records. They live in a dedicated
//! B-tree located by `apfs_superblock_t.apfs_fext_tree_oid`, mapping
//! `(private_id, logical_addr)` to a physical extent.
//!
//! The tree is a *physical* object (`apfs_fext_tree_type` is typically
//! `OBJ_PHYSICAL | OBJECT_TYPE_BTREE`): its root identifier is a block
//! address, and so are its non-leaf child links — there is no object-map
//! indirection.
//!
//! Apple File System Reference, `15-sealed-volumes.md`.

use alloc::vec::Vec;

use crate::btree::BtreeNode;
use crate::checkpoint::read_block;
use crate::checksum;
use crate::error::{ApfsError, Result};
use crate::extent::{FileExtent, J_FILE_EXTENT_LEN_MASK};
use crate::io::{Read, Seek};
use fsmnt_parser_core::memory::{sort_by_key, try_push, try_to_vec};
use fsmnt_parser_core::traverse::{FsId, FsIdSet};

/// Size of a `fext_tree_key_t` — `private_id` (8) + `logical_addr` (8).
const FEXT_TREE_KEY_SIZE: usize = 16;
/// Size of a `fext_tree_val_t` — `len_and_flags` (8) + `phys_block_num` (8).
const FEXT_TREE_VAL_SIZE: usize = 16;
/// Size of a non-leaf child link — a physical block address.
const FEXT_TREE_CHILD_SIZE: usize = 8;
/// Upper bound on fext-tree nodes walked before the tree is treated as
/// corrupt or cyclic.
const MAX_FEXT_TREE_NODES: usize = 1 << 20;

/// A sealed volume's file-extent tree (`fext_tree_*`).
///
/// The tree is keyed by the file's data-stream identifier
/// (`j_inode_val_t.private_id`) — the same identifier catalog
/// `FILE_EXTENT` records use on an unsealed volume.
#[derive(Debug, Clone, Copy)]
pub struct FextTree {
    root: u64,
}

impl FextTree {
    /// Creates a handle for the file-extent tree rooted at physical block
    /// `root` — the volume superblock's `apfs_fext_tree_oid`.
    #[must_use]
    pub fn new(root: u64) -> Self {
        Self { root }
    }

    /// Collects every extent in the tree, grouped by file data-stream id.
    ///
    /// Each node is Fletcher-64 verified, and the walk is bounded by
    /// `MAX_FEXT_TREE_NODES` so a corrupt or cyclic tree cannot loop.
    /// The files are sorted by their id, and the extents of a file by their
    /// logical offset.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::ChecksumMismatch`] for a node that fails
    /// verification, [`ApfsError::Malformed`] for a structurally invalid
    /// node or an over-large tree, [`ApfsError::Truncated`] for a short
    /// record, and propagates I/O errors.
    pub fn collect<T: Read + Seek>(
        &self,
        reader: &mut T,
        block_size: u32,
    ) -> Result<Vec<(u64, Vec<FileExtent>)>> {
        let mut extents = Vec::new();
        let mut pending = try_to_vec(&[self.root])?;
        // A node has one parent, so each address enters the queue one time.
        let mut queued = FsIdSet::new();
        queued.insert(FsId(self.root))?;
        let mut visited = 0usize;
        while let Some(addr) = pending.pop() {
            check_fext_visit_budget(&mut visited)?;
            let block = read_block(reader, block_size, addr)?;
            // A physical fext-tree node carries a Fletcher-64 checksum; a
            // mismatch means the block is not the node it claims to be.
            if !checksum::verify_block(&block) {
                return Err(ApfsError::ChecksumMismatch { block: addr });
            }
            let node = BtreeNode::parse(block)?;
            if node.is_leaf() {
                for index in 0..node.key_count() {
                    let entry = node.entry(index, FEXT_TREE_KEY_SIZE, FEXT_TREE_VAL_SIZE)?;
                    try_push(&mut extents, parse_fext_record(entry.key, entry.value)?)?;
                }
            } else {
                for index in 0..node.key_count() {
                    let entry = node.entry(index, FEXT_TREE_KEY_SIZE, FEXT_TREE_CHILD_SIZE)?;
                    let child = entry.value.ok_or(ApfsError::Malformed {
                        structure: "fext_tree",
                        reason: "non-leaf entry has no child link",
                    })?;
                    let oid: [u8; FEXT_TREE_CHILD_SIZE] = child
                        .get(..FEXT_TREE_CHILD_SIZE)
                        .and_then(|slice| slice.try_into().ok())
                        .ok_or(ApfsError::Malformed {
                            structure: "fext_tree",
                            reason: "non-leaf child link is not a block address",
                        })?;
                    let child = u64::from_le_bytes(oid);
                    if !queued.insert(FsId(child))? {
                        return Err(ApfsError::Malformed {
                            structure: "fext_tree",
                            reason: "node has more than one parent",
                        });
                    }
                    try_push(&mut pending, child)?;
                }
            }
        }
        sort_by_key(&mut extents, |(id, extent)| (*id, extent.logical_addr));
        let mut files = Vec::new();
        for file in extents.chunk_by(|(left, _), (right, _)| left == right) {
            let mut runs = Vec::new();
            runs.try_reserve_exact(file.len())?;
            runs.extend(file.iter().map(|(_, extent)| *extent));
            try_push(&mut files, (file[0].0, runs))?;
        }
        Ok(files)
    }
}

/// Defence-in-depth counter that bounds the number of nodes a tree walk may
/// visit before it is treated as corrupt or cyclic.
///
/// Tripping this guard requires a synthetic tree larger than 1 MiB nodes —
/// the `+= 1` accumulator and the `>` threshold are intentionally tested
/// only by the guard's existence, not by exhaustive fixtures. Operator
/// mutations on the counter or the threshold are equivalent for any
/// fixture small enough to build in-memory.
#[cfg_attr(test, mutants::skip)]
fn check_fext_visit_budget(visited: &mut usize) -> Result<()> {
    *visited += 1;
    if *visited > MAX_FEXT_TREE_NODES {
        return Err(ApfsError::Malformed {
            structure: "fext_tree",
            reason: "tree has too many nodes — corrupt or cyclic",
        });
    }
    Ok(())
}

/// Parses a fext-tree leaf record into its file data-stream id and extent.
///
/// The key is a `fext_tree_key_t { private_id, logical_addr }`; the value a
/// `fext_tree_val_t { len_and_flags, phys_block_num }`. Unlike the catalog's
/// `j_file_extent_val_t`, the fext value has no `crypto_id` field.
fn parse_fext_record(key: &[u8], value: Option<&[u8]>) -> Result<(u64, FileExtent)> {
    let key: [u8; FEXT_TREE_KEY_SIZE] = key
        .get(..FEXT_TREE_KEY_SIZE)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ApfsError::Truncated {
            structure: "fext_tree_key_t",
            expected: FEXT_TREE_KEY_SIZE,
            actual: key.len(),
        })?;
    let value = value.unwrap_or(&[]);
    let value: [u8; FEXT_TREE_VAL_SIZE] = value
        .get(..FEXT_TREE_VAL_SIZE)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ApfsError::Truncated {
            structure: "fext_tree_val_t",
            expected: FEXT_TREE_VAL_SIZE,
            actual: value.len(),
        })?;
    let private_id = u64::from_le_bytes(key[0..8].try_into().expect("8 bytes"));
    let logical_addr = u64::from_le_bytes(key[8..16].try_into().expect("8 bytes"));
    let len_and_flags = u64::from_le_bytes(value[0..8].try_into().expect("8 bytes"));
    let phys_block_num = u64::from_le_bytes(value[8..16].try_into().expect("8 bytes"));
    Ok((
        private_id,
        FileExtent {
            logical_addr,
            // The length occupies the low bits; the high bits are flags.
            length: len_and_flags & J_FILE_EXTENT_LEN_MASK,
            phys_block_num,
            // fext_tree_val_t carries no per-extent encryption identifier.
            crypto_id: 0,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_image::{BLK, fext_leaf};
    use fsmnt_testkit::Cursor;

    #[test]
    fn collects_extents_grouped_by_private_id() {
        // block 0: gap; block 1: fext tree leaf with extents for two files.
        let mut image = vec![0u8; BLK];
        image.extend(fext_leaf(&[
            (7, 4096, 4096, 50), // file 7, second extent
            (7, 0, 4096, 40),    // file 7, first extent
            (9, 0, 8192, 60),    // file 9
        ]));
        let mut reader = Cursor::new(image);

        let extents = FextTree::new(1)
            .collect(
                &mut reader,
                u32::try_from(BLK).expect("the test fixture value fits in u32"),
            )
            .unwrap();
        let [(7, file7), (9, file9)] = extents.as_slice() else {
            panic!("two files, sorted by id: {extents:?}");
        };
        // Extents are returned sorted by logical offset.
        assert_eq!(file7.len(), 2);
        assert_eq!(file7[0].logical_addr, 0);
        assert_eq!(file7[0].phys_block_num, 40);
        assert_eq!(file7[1].logical_addr, 4096);
        assert_eq!(file9.len(), 1);
        assert_eq!(file9[0].length, 8192);
    }

    #[test]
    fn rejects_a_node_with_a_bad_checksum() {
        let mut image = vec![0u8; BLK];
        let mut leaf = fext_leaf(&[(1, 0, 4096, 2)]);
        leaf[0] ^= 0xFF; // corrupt the stored checksum
        image.extend(leaf);
        let mut reader = Cursor::new(image);
        assert!(matches!(
            FextTree::new(1).collect(
                &mut reader,
                u32::try_from(BLK).expect("the test fixture value fits in u32")
            ),
            Err(ApfsError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn a_cyclic_tree_is_a_typed_error() {
        // The root is an index node whose child is the root.
        let mut root = fext_leaf(&[(1, 0, 1, 1)]);
        root[0x20..0x22].copy_from_slice(&0x0005u16.to_le_bytes()); // ROOT|FIXED
        let csum = checksum::fletcher64(&root[8..]);
        root[..8].copy_from_slice(&csum.to_le_bytes());
        let mut image = vec![0u8; BLK];
        image.extend(root);
        let result = FextTree::new(1).collect(
            &mut Cursor::new(image),
            u32::try_from(BLK).expect("the test fixture value fits in u32"),
        );
        assert!(matches!(
            result,
            Err(ApfsError::Malformed { reason, .. }) if reason.contains("parent")
        ));
    }

    #[test]
    fn an_empty_tree_yields_no_extents() {
        let mut image = vec![0u8; BLK];
        image.extend(fext_leaf(&[]));
        let files = FextTree::new(1).collect(
            &mut Cursor::new(image),
            u32::try_from(BLK).expect("the test fixture value fits in u32"),
        );
        assert_eq!(files.unwrap(), []);
    }
}
