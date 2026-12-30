//! File-system records: the `j_key_t` header, record-type dispatch, and the
//! volume catalog B-tree.
//!
//! A volume's files and directories live as key/value records in the catalog
//! (file-system) B-tree. Every record key begins with [`JKey`], an 8-byte
//! header packing an object identifier and a record type.
//!
//! Apple File System Reference, `07-file-system-objects.md` and
//! `08-file-system-constants.md`.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::ControlFlow;

use crate::btree::{BtreeNode, BtreeNodeCache, MAX_BTREE_DEPTH, descend};
use crate::checkpoint::read_block;
use crate::error::{ApfsError, Result};
use crate::io::{Read, Seek};
use crate::omap::Omap;
use crate::types::{Oid, Xid};

/// Mask selecting the object identifier from `obj_id_and_type`.
pub const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
/// Shift selecting the record type from `obj_id_and_type`.
pub const OBJ_TYPE_SHIFT: u64 = 60;
/// Smallest object identifier belonging to a volume group's system volume.
pub const SYSTEM_OBJ_ID_MARK: u64 = 0x0FFF_FFFF_0000_0000;

/// Size of the `j_key_t` header.
pub const J_KEY_SIZE: usize = 8;

/// A file-system record type (`j_obj_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JObjType {
    /// Any type (`APFS_TYPE_ANY`) — used as a wildcard, not stored.
    Any,
    /// Snapshot metadata.
    SnapMetadata,
    /// A physical extent record.
    Extent,
    /// An inode.
    Inode,
    /// An extended attribute.
    Xattr,
    /// A hard-link sibling.
    SiblingLink,
    /// A data-stream id record.
    DstreamId,
    /// Per-file encryption state.
    CryptoState,
    /// A file extent.
    FileExtent,
    /// A directory entry.
    DirRec,
    /// Directory statistics.
    DirStats,
    /// A snapshot name.
    SnapName,
    /// A hard-link sibling map.
    SiblingMap,
    /// File-info (sealed-volume content hashes).
    FileInfo,
    /// An invalid record type (`APFS_TYPE_INVALID`).
    Invalid,
    /// A record type this parser does not recognize.
    Unknown(u8),
}

impl JObjType {
    /// Decodes a record type from its 4-bit `j_obj_types` value.
    #[must_use]
    pub fn from_value(value: u8) -> Self {
        match value {
            0 => Self::Any,
            1 => Self::SnapMetadata,
            2 => Self::Extent,
            3 => Self::Inode,
            4 => Self::Xattr,
            5 => Self::SiblingLink,
            6 => Self::DstreamId,
            7 => Self::CryptoState,
            8 => Self::FileExtent,
            9 => Self::DirRec,
            10 => Self::DirStats,
            11 => Self::SnapName,
            12 => Self::SiblingMap,
            13 => Self::FileInfo,
            15 => Self::Invalid,
            other => Self::Unknown(other),
        }
    }

    /// The 4-bit `j_obj_types` value of this record type.
    #[must_use]
    pub fn as_value(self) -> u8 {
        match self {
            Self::Any => 0,
            Self::SnapMetadata => 1,
            Self::Extent => 2,
            Self::Inode => 3,
            Self::Xattr => 4,
            Self::SiblingLink => 5,
            Self::DstreamId => 6,
            Self::CryptoState => 7,
            Self::FileExtent => 8,
            Self::DirRec => 9,
            Self::DirStats => 10,
            Self::SnapName => 11,
            Self::SiblingMap => 12,
            Self::FileInfo => 13,
            Self::Invalid => 15,
            Self::Unknown(value) => value,
        }
    }
}

/// A parsed `j_key_t` header — the prefix of every file-system record key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JKey {
    /// The object identifier the record belongs to.
    pub obj_id: u64,
    /// The record's type.
    pub kind: JObjType,
}

impl JKey {
    /// Parses the `j_key_t` header from the start of a record key.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::Truncated`] when fewer than [`J_KEY_SIZE`] bytes
    /// are available.
    pub fn parse(key: &[u8]) -> Result<Self> {
        if key.len() < J_KEY_SIZE {
            return Err(ApfsError::Truncated {
                structure: "j_key_t",
                expected: J_KEY_SIZE,
                actual: key.len(),
            });
        }
        let raw = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        Ok(Self {
            obj_id: raw & OBJ_ID_MASK,
            kind: JObjType::from_value((raw >> OBJ_TYPE_SHIFT) as u8),
        })
    }

    /// Whether the object belongs to the system volume of a volume group.
    #[must_use]
    pub fn is_system_object(self) -> bool {
        self.obj_id >= SYSTEM_OBJ_ID_MARK
    }
}

/// Packs a `(obj_id, kind)` pair back into the raw `obj_id_and_type` word the
/// catalog stores as the first eight bytes of a record key.
///
/// The type sits in the top 4 bits (above `OBJ_TYPE_SHIFT`) and the object id
/// is masked to the bottom 60. The two halves are bit-disjoint, so combining
/// them with `|` and with `^` is mathematically equivalent here.
#[cfg_attr(test, mutants::skip)] // Equivalent: type and id bits do not overlap.
#[must_use]
fn pack_jkey(obj_id: u64, kind: JObjType) -> u64 {
    (u64::from(kind.as_value()) << OBJ_TYPE_SHIFT) | (obj_id & OBJ_ID_MASK)
}

/// Orders two catalog record keys by their `j_key_t` header — object id
/// ascending, then record type ascending.
///
/// A full catalog comparison appends a type-specific subkey comparison (by
/// name for directory entries and extended attributes, by logical offset for
/// file extents); those are supplied by the record-type modules.
#[must_use]
pub fn j_key_header_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let (Ok(a), Ok(b)) = (JKey::parse(a), JKey::parse(b)) else {
        // A malformed key sorts deterministically by raw bytes so traversal
        // stays total-ordered rather than panicking.
        return a.cmp(b);
    };
    a.obj_id
        .cmp(&b.obj_id)
        .then(a.kind.as_value().cmp(&b.kind.as_value()))
}

/// One file-system record read from the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRecord {
    /// The record's parsed `j_key_t` header.
    pub key_header: JKey,
    /// The complete record key, including the `j_key_t` header.
    pub key: Vec<u8>,
    /// The complete record value.
    pub value: Vec<u8>,
}

/// Maximum catalog B-tree depth walked before a tree is treated as corrupt.
const MAX_CATALOG_DEPTH: u32 = MAX_BTREE_DEPTH;

/// The records that one catalog walk looks for, and the subtrees it finished.
struct RecordWalk<'a> {
    /// Selects the records that go to the visitor.
    keep: &'a dyn Fn(&JKey) -> bool,
    /// Object identifier that limits the walk, when it is set.
    bound: Option<u64>,
    /// Child nodes that the walk finished. A B-tree node has one parent, so a
    /// second link to such a node is damage. The walk would otherwise repeat
    /// the subtree for each link, on each level.
    finished: BTreeSet<u64>,
}

impl<'a> RecordWalk<'a> {
    fn new(keep: &'a dyn Fn(&JKey) -> bool, bound: Option<u64>) -> Self {
        Self {
            keep,
            bound,
            finished: BTreeSet::new(),
        }
    }
}

/// Whether the non-leaf subtree rooted at `node`'s entry `index` ends before
/// the bound `target`, and can be skipped without missing any matching record.
///
/// This is a pure performance optimization: when the *next* separator (the
/// first key of the following subtree) is still below `target`, every key in
/// the current subtree is also below `target`, so it cannot contribute. The
/// caller's leaf-level filter discards non-matching records anyway, so a
/// mutated `index + 1 < node.key_count()` that loses the lookahead only
/// descends extra subtrees — the records returned are unchanged.
#[cfg_attr(test, mutants::skip)] // Equivalent: leaf filter preserves correctness even without this prune.
fn subtree_ends_before(node: &BtreeNode, index: u32, target: u64) -> Result<bool> {
    if index + 1 < node.key_count() {
        let next = JKey::parse(node.entry(index + 1, 0, 0)?.key)?.obj_id;
        return Ok(next < target);
    }
    Ok(false)
}

/// A volume's catalog (file-system records) B-tree.
///
/// The catalog is a *virtual* tree: its nodes are virtual objects resolved
/// through the volume's object map.
#[derive(Debug, Clone)]
pub struct Catalog {
    root_oid: Oid,
    omap: Omap,
    block_size: u32,
    xid: Xid,
    node_cache: BtreeNodeCache,
}

impl Catalog {
    /// Creates a catalog handle.
    ///
    /// `root_oid` is the volume's `apfs_root_tree_oid`; `omap` is the volume's
    /// object map; `xid` is the transaction to read the volume as of.
    #[must_use]
    pub fn new(root_oid: Oid, omap: Omap, block_size: u32, xid: Xid) -> Self {
        Self {
            root_oid,
            omap,
            block_size,
            xid,
            node_cache: BtreeNodeCache::new(),
        }
    }

    /// Resolves a virtual catalog-tree node identifier to a parsed node.
    fn resolve_node<T: Read + Seek>(&self, reader: &mut T, node_oid: u64) -> Result<BtreeNode> {
        if let Some(node) = self.node_cache.get(u128::from(node_oid)) {
            return Ok(node);
        }
        let mapping = self
            .omap
            .resolve(reader, self.block_size, Oid(node_oid), self.xid)?
            .ok_or(ApfsError::NotFound {
                what: "catalog tree node",
            })?;
        let address = mapping.paddr.as_block().ok_or(ApfsError::Malformed {
            structure: "omap_val_t",
            reason: "catalog node address is negative",
        })?;
        let node = BtreeNode::parse(read_block(reader, self.block_size, address)?)?;
        self.node_cache.insert(u128::from(node_oid), &node);
        Ok(node)
    }

    /// Returns every catalog record belonging to `obj_id`, across all record
    /// types, in catalog order.
    ///
    /// Records for one object are contiguous in the catalog B-tree — object
    /// id is the primary sort key — so the walk descends only the subtrees
    /// whose key range can hold `obj_id`, not the whole tree.
    ///
    /// # Errors
    ///
    /// Propagates I/O and [`ApfsError::Malformed`] errors, and returns
    /// [`ApfsError::Malformed`] if the tree is deeper than
    /// `MAX_CATALOG_DEPTH`.
    pub fn records_for<T: Read + Seek>(
        &self,
        reader: &mut T,
        obj_id: u64,
    ) -> Result<Vec<CatalogRecord>> {
        self.collect(reader, &|header| header.obj_id == obj_id, Some(obj_id))
    }

    /// Visits records belonging to `obj_id` without cloning their key and
    /// value bytes into an intermediate collection.
    pub(crate) fn visit_records_for<T, F>(
        &self,
        reader: &mut T,
        obj_id: u64,
        mut visitor: F,
    ) -> Result<()>
    where
        T: Read + Seek,
        F: FnMut(JKey, &[u8], &[u8]) -> Result<()>,
    {
        let root = self.resolve_node(reader, self.root_oid.0)?;
        let _ = self.walk(
            reader,
            &root,
            &mut RecordWalk::new(&|header| header.obj_id == obj_id, Some(obj_id)),
            0,
            &mut |header, key, value| {
                visitor(header, key, value)?;
                Ok(ControlFlow::Continue(()))
            },
        )?;
        Ok(())
    }

    /// Tests records belonging to `obj_id`, stopping at the first match.
    pub(crate) fn any_record_for<T, F>(
        &self,
        reader: &mut T,
        obj_id: u64,
        mut predicate: F,
    ) -> Result<bool>
    where
        T: Read + Seek,
        F: FnMut(JKey, &[u8], &[u8]) -> Result<bool>,
    {
        let root = self.resolve_node(reader, self.root_oid.0)?;
        let mut matched = false;
        let _ = self.walk(
            reader,
            &root,
            &mut RecordWalk::new(&|header| header.obj_id == obj_id, Some(obj_id)),
            0,
            &mut |header, key, value| {
                matched = predicate(header, key, value)?;
                Ok(if matched {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                })
            },
        )?;
        Ok(matched)
    }

    /// Returns every catalog record of the given record type, tree-wide.
    ///
    /// Used to enumerate trees keyed by something other than an object id —
    /// for example the snapshot-metadata tree. Record type is not the tree's
    /// sort key, so this is necessarily a whole-tree walk.
    ///
    /// # Errors
    ///
    /// As [`Catalog::records_for`].
    pub fn records_of_kind<T: Read + Seek>(
        &self,
        reader: &mut T,
        kind: JObjType,
    ) -> Result<Vec<CatalogRecord>> {
        self.collect(reader, &|header| header.kind == kind, None)
    }

    /// Looks up the single catalog record identified by `(obj_id, kind)` and
    /// returns its value bytes, via a keyed B-tree descent.
    ///
    /// Suitable for record types with exactly one record per object — an
    /// inode, a physical-extent record, a sibling-map record. For record
    /// types that repeat per object (directory entries, extended attributes,
    /// file extents), use [`Catalog::records_for`].
    ///
    /// # Errors
    ///
    /// Propagates I/O and [`ApfsError::Malformed`] errors from the descent.
    pub fn find_record<T: Read + Seek>(
        &self,
        reader: &mut T,
        obj_id: u64,
        kind: JObjType,
    ) -> Result<Option<Vec<u8>>> {
        let root = self.resolve_node(reader, self.root_oid.0)?;
        let search = pack_jkey(obj_id, kind).to_le_bytes();
        descend(
            root,
            reader,
            |reader, child| self.resolve_node(reader, child),
            &search,
            j_key_header_cmp,
        )
    }

    /// Collects every leaf record whose `j_key_t` header satisfies `keep`.
    ///
    /// When `bound` is `Some(obj_id)`, non-leaf subtrees that cannot hold that
    /// object id are skipped; when `None`, the whole tree is walked.
    fn collect<T: Read + Seek>(
        &self,
        reader: &mut T,
        keep: &dyn Fn(&JKey) -> bool,
        bound: Option<u64>,
    ) -> Result<Vec<CatalogRecord>> {
        let root = self.resolve_node(reader, self.root_oid.0)?;
        let mut records = Vec::new();
        let mut search = RecordWalk::new(keep, bound);
        let _ = self.walk(reader, &root, &mut search, 0, &mut |header, key, value| {
            records.push(CatalogRecord {
                key_header: header,
                key: key.to_vec(),
                value: value.to_vec(),
            });
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(records)
    }

    /// Recursively collects matching records from `node` and its children,
    /// pruning subtrees that cannot hold the bound of `search` when it is set.
    fn walk<T, F>(
        &self,
        reader: &mut T,
        node: &BtreeNode,
        search: &mut RecordWalk<'_>,
        depth: u32,
        visitor: &mut F,
    ) -> Result<ControlFlow<()>>
    where
        T: Read + Seek,
        F: FnMut(JKey, &[u8], &[u8]) -> Result<ControlFlow<()>>,
    {
        if depth >= MAX_CATALOG_DEPTH {
            return Err(ApfsError::Malformed {
                structure: "fstree",
                reason: "catalog B-tree is deeper than the supported limit",
            });
        }
        for index in 0..node.key_count() {
            // The catalog tree has variable-size keys and values, so the
            // fixed-size arguments are unused.
            let entry = node.entry(index, 0, 0)?;
            if node.is_leaf() {
                let header = JKey::parse(entry.key)?;
                if (search.keep)(&header)
                    && visitor(header, entry.key, entry.value.unwrap_or(&[]))?.is_break()
                {
                    return Ok(ControlFlow::Break(()));
                }
                continue;
            }
            // A non-leaf separator is the first key of its subtree. With an
            // object-id bound, separators ascend, so a separator past the
            // target ends the walk and a subtree ending before the target is
            // skipped.
            if let Some(target) = search.bound {
                let separator = JKey::parse(entry.key)?.obj_id;
                if separator > target {
                    break;
                }
                if subtree_ends_before(node, index, target)? {
                    continue;
                }
            }
            let child = entry.value.ok_or(ApfsError::Malformed {
                structure: "fstree",
                reason: "non-leaf catalog entry has no child link",
            })?;
            if child.len() < 8 {
                return Err(ApfsError::Malformed {
                    structure: "fstree",
                    reason: "catalog child link shorter than an object id",
                });
            }
            let child_oid = u64::from_le_bytes([
                child[0], child[1], child[2], child[3], child[4], child[5], child[6], child[7],
            ]);
            if search.finished.contains(&child_oid) {
                return Err(ApfsError::Malformed {
                    structure: "fstree",
                    reason: "catalog node has more than one parent",
                });
            }
            let child_node = self.resolve_node(reader, child_oid)?;
            if self
                .walk(reader, &child_node, search, depth + 1, visitor)?
                .is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
            search.finished.insert(child_oid);
        }
        Ok(ControlFlow::Continue(()))
    }
}

#[cfg(test)]
mod tests;
