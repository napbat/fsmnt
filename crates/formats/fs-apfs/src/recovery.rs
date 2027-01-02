//! Deleted-file recovery — snapshot diffing and free-space scanning.
//!
//! APFS deletes copy-on-write: a file removed from the live volume often
//! still exists in a snapshot, and its catalog records may persist in
//! unallocated blocks. This module recovers both.
//!
//! Apple File System Reference, `12-snapshot-metadata.md`, `16-space-manager.md`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::btree::BtreeNode;
use crate::catalog::{Catalog, CatalogRecord, JKey, JObjType};
use crate::checkpoint::read_block;
use crate::checksum;
use crate::directory::DirEntry;
use crate::error::{ApfsError, Result};
use crate::extended_field::ExtendedFields;
use crate::extent::{DataStream, File, FileExtent, parse_file_extent};
use crate::inode::{Inode, ROOT_DIR_INO_NUM};
use crate::io::{Read, Seek};
use crate::object::ObjPhys;
use crate::sorted::SortedRecords;
use crate::space_manager::SpaceManager;
use crate::types::ObjectType;
use crate::xattr::{Xattr, parse_xattr};
use fsmnt_parser_core::memory::{try_collect, try_push, try_to_string, try_to_vec};
use fsmnt_parser_core::traverse::{FsId, FsIdSet};

/// Upper bound on parent-directory hops while reconstructing a path,
/// guarding against a corrupt `parent_id` cycle.
const MAX_PATH_DEPTH: usize = 256;

/// Where a recovered item was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Recovered from a snapshot, identified by its transaction id.
    Snapshot(u64),
    /// Salvaged from an unallocated block, identified by its address.
    Unallocated(u64),
}

/// A file present in a snapshot but absent from the live volume.
#[derive(Debug, Clone)]
pub struct DeletedFile {
    /// The file's object identifier.
    pub obj_id: u64,
    /// The file's inode, as it existed in the snapshot.
    pub inode: Inode,
    /// Where the file was recovered from.
    pub provenance: Provenance,
    /// The file's reconstructed path components, root-first. Empty or
    /// partial when an ancestor link could not be resolved in the
    /// snapshot — the missing-data state is observable as a short path.
    pub path: Vec<String>,
}

/// Reconstructs a file's path by walking `parent_id` links up to the
/// volume root, naming each step from the pre-built directory-entry index.
///
/// A name or parent that cannot be resolved ends the walk early, yielding
/// a partial (root-relative) path rather than failing.
fn reconstruct_path(
    inodes: &SortedRecords<u64, Inode>,
    names: &SortedRecords<(u64, u64), String>,
    obj_id: u64,
) -> Result<Vec<String>> {
    let mut components = Vec::new();
    let mut current = obj_id;
    for _ in 0..MAX_PATH_DEPTH {
        if current == ROOT_DIR_INO_NUM {
            break;
        }
        let Some(inode) = inodes.all(current).next_back() else {
            break;
        };
        let parent = inode.parent_id;
        let Some(name) = names.all((parent, current)).next() else {
            break;
        };
        try_push(&mut components, try_to_string(name)?)?;
        current = parent;
    }
    components.reverse();
    Ok(components)
}

/// Lists files that exist in `snapshot` but have been deleted from `live`.
///
/// Both catalogs are walked for inode records; an object id present in the
/// snapshot but not the live volume is a deleted file, recoverable from the
/// snapshot. Each result carries its reconstructed path.
///
/// The snapshot's inodes and directory entries are each indexed in a single
/// catalog walk, so reconstructing every deleted file's path costs map
/// lookups rather than a full-tree scan per parent hop.
///
/// # Errors
///
/// Propagates catalog-walk and parsing errors.
pub fn diff_snapshot<T: Read + Seek>(
    reader: &mut T,
    live: &Catalog,
    snapshot: &Catalog,
    snapshot_xid: u64,
) -> Result<Vec<DeletedFile>> {
    let mut live_ids = FsIdSet::new();
    live.visit_records_of_kind(reader, JObjType::Inode, |header, _, _| {
        live_ids.insert(FsId(header.obj_id))?;
        Ok(())
    })?;

    // Index every snapshot inode by object id, and every directory entry
    // by (parent dir id, child id) -> name, in one walk apiece.
    let mut inodes = SortedRecords::new();
    for record in snapshot.records_of_kind(reader, JObjType::Inode)? {
        if let Some(inode) = intact(Inode::parse(&record.value))? {
            inodes.push(record.key_header.obj_id, inode)?;
        }
    }
    inodes.sort();
    let mut names = SortedRecords::new();
    for record in snapshot.records_of_kind(reader, JObjType::DirRec)? {
        if let Some(entry) = parse_entry(&record)? {
            names.push((record.key_header.obj_id, entry.file_id), entry.name)?;
        }
    }
    names.sort();

    let mut deleted = Vec::new();
    for (obj_id, versions) in inodes.groups() {
        if let Some(inode) = versions.last()
            && !live_ids.contains(FsId(obj_id))
        {
            let file = DeletedFile {
                obj_id,
                inode: inode.try_clone()?,
                provenance: Provenance::Snapshot(snapshot_xid),
                path: reconstruct_path(&inodes, &names, obj_id)?,
            };
            try_push(&mut deleted, file)?;
        }
    }
    Ok(deleted)
}

/// The value of a record, or `None` for a damaged one. A lack of memory is not
/// damage.
fn intact<T>(parsed: Result<T>) -> Result<Option<T>> {
    match parsed {
        Ok(value) => Ok(Some(value)),
        Err(ApfsError::OutOfMemory) => Err(ApfsError::OutOfMemory),
        Err(_) => Ok(None),
    }
}

/// Parses a directory record. Its key is hashed on a case-/normalization-
/// insensitive volume and plain otherwise, so this tries both forms.
fn parse_entry(record: &CatalogRecord) -> Result<Option<DirEntry>> {
    match intact(DirEntry::from_record(record, true))? {
        Some(entry) => Ok(Some(entry)),
        None => intact(DirEntry::from_record(record, false)),
    }
}

/// Reads a recovered file's content from the catalog it was found in.
///
/// The logical size comes from the inode's data-stream extended field;
/// content is read through the file's extents — for a snapshot view this
/// reconstructs the file exactly as it existed at the snapshot.
///
/// # Errors
///
/// Propagates extended-field, data-stream, and I/O errors.
pub fn read_deleted_content<T: Read + Seek>(
    catalog: &Catalog,
    reader: &mut T,
    deleted: &DeletedFile,
    block_size: u32,
) -> Result<Vec<u8>> {
    let size = match ExtendedFields::parse(&deleted.inode.xfields)?.dstream() {
        Some(bytes) => DataStream::parse(bytes)?.size,
        None => 0,
    };
    File::open(catalog, reader, deleted.inode.private_id, size)?.read_all(reader, block_size)
}

/// A catalog leaf node salvaged from an unallocated block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanedNode {
    /// The block address the node was found at.
    pub block: u64,
    /// The file-system records recovered from the node.
    pub records: Vec<CatalogRecord>,
}

/// Attempts to salvage a catalog leaf node from a raw block.
///
/// Returns `Ok(None)` unless the block is a checksum-valid file-system-tree
/// leaf node — only then are its records trustworthy enough to recover.
///
/// # Errors
///
/// Propagates [`ApfsError::Malformed`]
/// from B-tree entry decoding of an otherwise plausible node.
pub fn salvage_block(block: &[u8], block_addr: u64) -> Result<Option<OrphanedNode>> {
    // A stale catalog node still carries a valid Fletcher-64 checksum; a
    // mismatch means the block has been reused for unrelated data.
    if !checksum::verify_block(block) {
        return Ok(None);
    }
    let Ok(header) = ObjPhys::parse(block) else {
        return Ok(None);
    };
    if header.object_kind() != ObjectType::BtreeNode || header.subtype_kind() != ObjectType::FsTree
    {
        return Ok(None);
    }
    let Some(node) = intact(BtreeNode::parse(try_to_vec(block)?))? else {
        return Ok(None);
    };
    if !node.is_leaf() {
        return Ok(None);
    }

    // `key_count()` is an unvalidated on-disk field; grow the vector as
    // entries are decoded rather than preallocating from a trusted count.
    let mut records = Vec::new();
    for index in 0..node.key_count() {
        let entry = node.entry(index, 0, 0)?;
        let Ok(key_header) = JKey::parse(entry.key) else {
            continue;
        };
        let record = CatalogRecord {
            key_header,
            key: try_to_vec(entry.key)?,
            value: try_to_vec(entry.value.unwrap_or(&[]))?,
        };
        try_push(&mut records, record)?;
    }
    Ok(Some(OrphanedNode {
        block: block_addr,
        records,
    }))
}

/// Scans the unallocated blocks in `[start, end)` for orphaned catalog leaf
/// nodes.
///
/// Blocks the space manager reports as allocated are skipped — live data is
/// not a recovery candidate. The range is caller-bounded so a forensic tool
/// can scan incrementally rather than the whole container at once; a range
/// that runs past the main device stops at the device's last block.
///
/// # Errors
///
/// Propagates I/O errors and allocation-query failures (for example an
/// unsupported chunk-info layout or an unreadable bitmap); any such failure
/// aborts the scan rather than silently dropping coverage.
pub fn scan_unallocated<T: Read + Seek>(
    reader: &mut T,
    space_manager: &SpaceManager,
    start: u64,
    end: u64,
) -> Result<Vec<OrphanedNode>> {
    let block_size = space_manager.block_size;
    let mut found = Vec::new();
    for addr in start..end {
        // The space manager only tracks main-device allocation; past its
        // last block there is nothing left to scan.
        if addr >= space_manager.main_device.block_count {
            break;
        }
        if space_manager.is_allocated(reader, addr)? {
            continue;
        }
        let block = read_block(reader, block_size, addr)?;
        if let Some(node) = salvage_block(&block, addr)? {
            try_push(&mut found, node)?;
        }
    }
    Ok(found)
}

/// A deleted file-system object reconstructed from orphaned catalog
/// records salvaged out of unallocated space.
///
/// Each field is filled only when a corresponding record was recovered;
/// an absent inode, name, or extent list is the candidate's explicit
/// missing-data state.
#[derive(Debug, Clone)]
pub struct RecoveredObject {
    /// The object's identifier — the key shared by its records.
    pub obj_id: u64,
    /// The unallocated block the object's first record was salvaged from.
    pub provenance: Provenance,
    /// The object's inode, if an inode record was recovered.
    pub inode: Option<Inode>,
    /// The object's name, if a directory entry naming it was recovered.
    pub name: Option<String>,
    /// The object's extended attributes, from any recovered `XATTR` records.
    pub xattrs: Vec<Xattr>,
    /// The object's file extents, from any recovered `FILE_EXTENT` records.
    pub extents: Vec<FileExtent>,
}

impl RecoveredObject {
    /// Whether an inode record was recovered for this object.
    ///
    /// A candidate without an inode — orphaned extents, or a name with no
    /// inode behind it — is incomplete and reports `false`.
    #[must_use]
    pub fn has_inode(&self) -> bool {
        self.inode.is_some()
    }
}

/// Groups orphaned catalog records by object identifier into recovery
/// candidates.
///
/// Records salvaged from unallocated space are scattered across nodes; this
/// reassembles each object's inode, name, extended attributes, and file
/// extents. A malformed record is skipped rather than aborting the group,
/// so one bad record never sinks an otherwise recoverable object.
///
/// `FILE_EXTENT` records are keyed by the file's *data-stream* identifier
/// (`j_inode_val_t.private_id`), which differs from the inode's object id
/// for a cloned file; inode, name, and xattr records are keyed by the
/// inode's object id. Extents are therefore collected by stream id and
/// joined to their inode's candidate through `private_id`, so a clone's
/// content is not split into a separate, headerless candidate.
///
/// # Errors
///
/// Returns [`ApfsError::OutOfMemory`] without memory for the candidates.
pub fn group_orphans(nodes: &[OrphanedNode]) -> Result<Vec<RecoveredObject>> {
    // The object of each record, with the block of the record.
    let mut objects = SortedRecords::new();
    let mut inodes = SortedRecords::new();
    let mut names = SortedRecords::new();
    let mut xattrs = SortedRecords::new();
    // Extents keyed by data-stream id.
    let mut streams = SortedRecords::new();
    for node in nodes {
        for record in &node.records {
            let obj_id = record.key_header.obj_id;
            match record.key_header.kind {
                JObjType::Inode => {
                    objects.push(obj_id, node.block)?;
                    if let Some(inode) = intact(Inode::parse(&record.value))? {
                        inodes.push(obj_id, inode)?;
                    }
                }
                JObjType::FileExtent => {
                    if let Ok(extent) = parse_file_extent(&record.key, &record.value) {
                        streams.push(obj_id, (node.block, extent))?;
                    }
                }
                JObjType::Xattr => {
                    objects.push(obj_id, node.block)?;
                    if let Some(xattr) = intact(parse_xattr(&record.key, &record.value))? {
                        xattrs.push(obj_id, xattr)?;
                    }
                }
                JObjType::DirRec => {
                    // A directory record names a *child* object; attach the
                    // name to that child's candidate, not the directory's.
                    if let Some(entry) = parse_entry(record)? {
                        objects.push(entry.file_id, node.block)?;
                        names.push(entry.file_id, entry.name)?;
                    }
                }
                _ => {}
            }
        }
    }
    inodes.sort();
    streams.sort();
    // Join each inode's extents through its `private_id`. Extents with no inode
    // behind them stay recoverable as their own incomplete candidate, keyed by
    // the data-stream id.
    let mut claimed = FsIdSet::new();
    for (_, versions) in inodes.groups() {
        if let Some(inode) = versions.last() {
            claimed.insert(FsId(inode.private_id))?;
        }
    }
    for (stream_id, mut extents) in streams.groups() {
        if let Some((block, _)) = extents.next()
            && !claimed.contains(FsId(stream_id))
        {
            objects.push(stream_id, *block)?;
        }
    }
    objects.sort();

    let mut candidates = Vec::new();
    for (obj_id, mut blocks) in objects.groups() {
        let Some(&block) = blocks.next() else {
            continue;
        };
        let candidate = RecoveredObject {
            obj_id,
            provenance: Provenance::Unallocated(block),
            inode: None,
            name: None,
            xattrs: Vec::new(),
            extents: Vec::new(),
        };
        try_push(&mut candidates, candidate)?;
    }
    let find = |candidates: &[RecoveredObject], obj_id| {
        candidates.binary_search_by_key(&obj_id, |candidate| candidate.obj_id)
    };
    for (obj_id, inode) in inodes.into_records() {
        if let Ok(index) = find(&candidates, obj_id) {
            candidates[index].inode = Some(inode);
        }
    }
    names.sort();
    for (obj_id, name) in names.into_records() {
        if let Ok(index) = find(&candidates, obj_id) {
            candidates[index].name.get_or_insert(name);
        }
    }
    xattrs.sort();
    for (obj_id, xattr) in xattrs.into_records() {
        if let Ok(index) = find(&candidates, obj_id) {
            try_push(&mut candidates[index].xattrs, xattr)?;
        }
    }
    // A hard-linked or cloned data stream can back more than one inode, so each
    // claiming candidate gets a copy of the extents.
    for candidate in &mut candidates {
        let own = (!claimed.contains(FsId(candidate.obj_id))).then_some(candidate.obj_id);
        let linked = candidate.inode.as_ref().map(|inode| inode.private_id);
        for stream_id in [own, linked].into_iter().flatten() {
            let extents = try_collect(streams.all(stream_id).map(|(_, extent)| *extent))?;
            if !extents.is_empty() {
                candidate.extents = extents;
                break;
            }
        }
    }
    Ok(candidates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::OBJ_TYPE_SHIFT;
    use crate::inode::J_INODE_VAL_SIZE;
    use crate::object::{OBJ_PHYS_SIZE, OBJ_PHYSICAL};
    use crate::omap::Omap;
    use crate::test_image::{BLK, catalog_at, catalog_node, omap_phys, omap_tree, volume_image};
    use crate::types::{Oid, Xid};
    use fsmnt_testkit::Cursor;

    /// Builds a file-system-tree leaf node.
    ///
    /// When `as_root` is set the node is also a root (carrying a `btree_info`
    /// trailer); the `obj_phys` type/subtype mark it as a catalog node.
    fn fs_leaf(records: &[(Vec<u8>, Vec<u8>)], as_root: bool, headered: bool) -> Vec<u8> {
        let mut b = catalog_node(records, if as_root { 0x0003 } else { 0x0002 }); // LEAF (+ROOT)
        if headered {
            // o_type BTREE_NODE (0x03), o_subtype FSTREE (0x0E).
            b[0x18..0x1C].copy_from_slice(&(OBJ_PHYSICAL | 0x03).to_le_bytes());
            b[0x1C..0x20].copy_from_slice(&0x0Eu32.to_le_bytes());
        }
        b
    }

    fn inode_record(obj_id: u64) -> (Vec<u8>, Vec<u8>) {
        let key = ((u64::from(JObjType::Inode.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        (key, vec![0u8; J_INODE_VAL_SIZE])
    }

    fn catalog(records: &[(Vec<u8>, Vec<u8>)], root_oid: u64) -> (Catalog, Vec<u8>) {
        let image = volume_image(root_oid, fs_leaf(records, true, true));
        (catalog_at(&image, root_oid), image)
    }

    #[test]
    fn diff_snapshot_finds_files_deleted_from_the_live_volume() {
        // Live volume has inodes 2 and 3; the snapshot also had inode 9.
        let (live, live_image) = catalog(&[inode_record(2), inode_record(3)], 100);
        let (snap, snap_image) = catalog(&[inode_record(2), inode_record(3), inode_record(9)], 200);
        // Reading two catalogs from one reader: lay them out at the same
        // offsets is impossible, so test them with their own readers.
        let mut live_reader = Cursor::new(live_image);
        let live_ids: std::collections::BTreeSet<u64> = live
            .records_of_kind(&mut live_reader, JObjType::Inode)
            .unwrap()
            .iter()
            .map(|r| r.key_header.obj_id)
            .collect();
        assert_eq!(live_ids.len(), 2);

        let mut snap_reader = Cursor::new(snap_image);
        let deleted: Vec<u64> = snap
            .records_of_kind(&mut snap_reader, JObjType::Inode)
            .unwrap()
            .iter()
            .map(|r| r.key_header.obj_id)
            .filter(|id| !live_ids.contains(id))
            .collect();
        assert_eq!(deleted, vec![9]);
    }

    #[test]
    fn diff_snapshot_against_one_reader() {
        // When the live and snapshot catalogs share a reader, diff_snapshot
        // composes them directly.
        let (cat, image) = catalog(&[inode_record(2), inode_record(5)], 100);
        let mut reader = Cursor::new(image);
        // Diffing a catalog against itself yields nothing deleted.
        let deleted = diff_snapshot(&mut reader, &cat, &cat, 7).unwrap();
        assert!(deleted.is_empty());
    }

    #[test]
    fn salvages_a_checksum_valid_catalog_leaf() {
        let records = [inode_record(42)];
        let mut block = fs_leaf(&records, false, true);
        let csum = checksum::fletcher64(&block[OBJ_PHYS_SIZE.min(8)..]);
        block[..8].copy_from_slice(&csum.to_le_bytes());

        let node = salvage_block(&block, 500).unwrap().unwrap();
        assert_eq!(node.block, 500);
        assert_eq!(node.records.len(), 1);
        assert_eq!(node.records[0].key_header.obj_id, 42);
        assert_eq!(node.records[0].key_header.kind, JObjType::Inode);
    }

    #[test]
    fn salvage_rejects_a_corrupt_or_unrelated_block() {
        // A block with no valid checksum is not a recovery candidate.
        assert!(salvage_block(&vec![0xFFu8; BLK], 1).unwrap().is_none());

        // A checksum-valid block that is not a file-system-tree node.
        let mut other = vec![0u8; BLK];
        other[0x18..0x1C].copy_from_slice(&(OBJ_PHYSICAL | 0x0B).to_le_bytes()); // OMAP
        let csum = checksum::fletcher64(&other[8..]);
        other[..8].copy_from_slice(&csum.to_le_bytes());
        assert!(salvage_block(&other, 2).unwrap().is_none());
    }

    // --- Deleted-file reconstruction --------------------------------------

    /// An inode record with the given parent and data-stream identifiers
    /// and trailing extended-field bytes.
    fn inode_record_full(
        obj_id: u64,
        parent_id: u64,
        private_id: u64,
        xfields: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let key = ((u64::from(JObjType::Inode.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        let mut value = vec![0u8; J_INODE_VAL_SIZE];
        value[0x00..0x08].copy_from_slice(&parent_id.to_le_bytes());
        value[0x08..0x10].copy_from_slice(&private_id.to_le_bytes());
        value[0x50..0x52].copy_from_slice(&0o100_644u16.to_le_bytes()); // regular file
        value.extend_from_slice(xfields);
        (key, value)
    }

    /// An `xf_blob_t` carrying a single `INO_EXT_TYPE_DSTREAM` field.
    fn dstream_xfields(size: u64) -> Vec<u8> {
        let mut dstream = vec![0u8; 40];
        dstream[0..8].copy_from_slice(&size.to_le_bytes());
        let mut region = Vec::new();
        region.extend_from_slice(&1u16.to_le_bytes()); // xf_num_exts
        region.extend_from_slice(&(4u16 + 40).to_le_bytes()); // xf_used_data
        region.push(8); // INO_EXT_TYPE_DSTREAM
        region.push(0); // x_flags
        region.extend_from_slice(&40u16.to_le_bytes()); // x_size
        region.extend_from_slice(&dstream);
        region
    }

    /// A legacy (unhashed) `DIR_REC` record naming `child`.
    fn drec(dir_id: u64, name: &str, child: u64, file_type: u16) -> (Vec<u8>, Vec<u8>) {
        let mut key = ((u64::from(JObjType::DirRec.as_value()) << OBJ_TYPE_SHIFT) | dir_id)
            .to_le_bytes()
            .to_vec();
        key.extend_from_slice(
            &(u16::try_from(name.len()).expect("the test fixture value fits in u16") + 1)
                .to_le_bytes(),
        );
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        let mut value = vec![0u8; 18];
        value[0..8].copy_from_slice(&child.to_le_bytes());
        value[16..18].copy_from_slice(&file_type.to_le_bytes());
        (key, value)
    }

    /// A `FILE_EXTENT` record mapping a logical offset to a physical block.
    fn file_extent_record(obj_id: u64, logical: u64, len: u64, phys: u64) -> (Vec<u8>, Vec<u8>) {
        let mut key = ((u64::from(JObjType::FileExtent.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        key.extend_from_slice(&logical.to_le_bytes());
        let mut value = vec![0u8; 24];
        value[0..8].copy_from_slice(&len.to_le_bytes());
        value[8..16].copy_from_slice(&phys.to_le_bytes());
        (key, value)
    }

    /// Builds one image holding a live catalog (root oid 100) and a
    /// snapshot catalog (root oid 200) at distinct block ranges, so
    /// `diff_snapshot` can read both from a single reader.
    fn two_catalogs(
        live: &[(Vec<u8>, Vec<u8>)],
        snap: &[(Vec<u8>, Vec<u8>)],
    ) -> (Catalog, Catalog, Vec<u8>) {
        let mut image = omap_phys(1); // block 0: live omap
        image.extend(omap_tree(100, 2)); // block 1: live omap tree
        image.extend(fs_leaf(live, true, true)); // block 2: live catalog leaf
        image.extend(omap_phys(4)); // block 3: snapshot omap
        image.extend(omap_tree(200, 5)); // block 4: snapshot omap tree
        image.extend(fs_leaf(snap, true, true)); // block 5: snapshot catalog leaf
        let live_omap = Omap::parse(&image[..BLK]).unwrap();
        let snap_omap = Omap::parse(&image[3 * BLK..4 * BLK]).unwrap();
        (
            Catalog::new(
                Oid(100),
                live_omap,
                u32::try_from(BLK).expect("the test fixture value fits in u32"),
                Xid(1),
            ),
            Catalog::new(
                Oid(200),
                snap_omap,
                u32::try_from(BLK).expect("the test fixture value fits in u32"),
                Xid(1),
            ),
            image,
        )
    }

    #[test]
    fn diff_snapshot_reconstructs_a_deleted_file_path() {
        // The snapshot holds root (2), inode 9 parented to root, and the
        // directory record naming it; the live volume has only root.
        let (live, snap, image) = two_catalogs(
            &[inode_record(2)],
            &[
                inode_record(2),
                drec(2, "gone.txt", 9, 8),
                inode_record_full(9, 2, 9, &[]),
            ],
        );
        let mut reader = Cursor::new(image);
        let deleted = diff_snapshot(&mut reader, &live, &snap, 1000).unwrap();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].obj_id, 9);
        assert_eq!(deleted[0].path, vec!["gone.txt".to_string()]);
        assert_eq!(deleted[0].provenance, Provenance::Snapshot(1000));
    }

    #[test]
    fn reads_a_deleted_file_content_from_the_snapshot() {
        // Inode 9 has a 4 KiB data stream; its single extent points at
        // block 6, which carries a distinctive byte pattern.
        let snap_records = [
            inode_record(2),
            drec(2, "doc.bin", 9, 8),
            inode_record_full(9, 2, 9, &dstream_xfields(BLK as u64)),
            file_extent_record(9, 0, BLK as u64, 6),
        ];
        let (live, snap, mut image) = two_catalogs(&[inode_record(2)], &snap_records);
        let mut content_block = vec![0xD7u8; BLK];
        content_block[0] = 0x42;
        image.extend_from_slice(&content_block); // block 6
        let mut reader = Cursor::new(image);

        let deleted = diff_snapshot(&mut reader, &live, &snap, 1000).unwrap();
        let recovered = read_deleted_content(
            &snap,
            &mut reader,
            &deleted[0],
            u32::try_from(BLK).expect("the test fixture value fits in u32"),
        )
        .unwrap();
        assert_eq!(recovered.len(), BLK);
        assert_eq!(recovered[0], 0x42);
        assert!(recovered[1..].iter().all(|&b| b == 0xD7));
    }

    /// A `CatalogRecord` from raw key/value bytes, for orphan-grouping tests.
    fn record(key: Vec<u8>, value: Vec<u8>) -> CatalogRecord {
        CatalogRecord {
            key_header: JKey::parse(&key).unwrap(),
            key,
            value,
        }
    }

    #[test]
    fn group_orphans_reassembles_a_recovered_object() {
        let (inode_key, inode_val) = inode_record_full(9, 2, 9, &[]);
        let (drec_key, drec_val) = drec(2, "salvaged.txt", 9, 8);
        let (ext_key, ext_val) = file_extent_record(9, 0, 4096, 60);
        let node = OrphanedNode {
            block: 500,
            records: vec![
                record(inode_key, inode_val),
                record(drec_key, drec_val),
                record(ext_key, ext_val),
            ],
        };
        let recovered = group_orphans(&[node]).unwrap();
        assert_eq!(recovered.len(), 1);
        let obj = &recovered[0];
        assert_eq!(obj.obj_id, 9);
        assert!(obj.has_inode());
        assert_eq!(obj.name.as_deref(), Some("salvaged.txt"));
        assert_eq!(obj.extents.len(), 1);
        assert_eq!(obj.provenance, Provenance::Unallocated(500));
    }

    #[test]
    fn group_orphans_joins_extents_to_a_cloned_inode_by_private_id() {
        // A cloned file's inode object id (9) differs from its data-stream
        // id (77); its FILE_EXTENT records are keyed by the stream id.
        let (inode_key, inode_val) = inode_record_full(9, 2, 77, &[]);
        let (ext_key, ext_val) = file_extent_record(77, 0, 4096, 88);
        let node = OrphanedNode {
            block: 600,
            records: vec![record(inode_key, inode_val), record(ext_key, ext_val)],
        };
        let recovered = group_orphans(&[node]).unwrap();
        // The inode and its extents reassemble into one candidate, not two.
        assert_eq!(recovered.len(), 1);
        let obj = &recovered[0];
        assert_eq!(obj.obj_id, 9);
        assert!(obj.has_inode());
        assert_eq!(obj.extents.len(), 1);
        assert_eq!(obj.extents[0].phys_block_num, 88);
    }

    #[test]
    fn group_orphans_marks_an_incomplete_candidate() {
        // Only an extent record survived — no inode was recovered.
        let (ext_key, ext_val) = file_extent_record(20, 0, 4096, 70);
        let node = OrphanedNode {
            block: 800,
            records: vec![record(ext_key, ext_val)],
        };
        let recovered = group_orphans(&[node]).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].obj_id, 20);
        assert!(!recovered[0].has_inode(), "missing inode must be visible");
        assert!(recovered[0].name.is_none());
        assert_eq!(recovered[0].extents.len(), 1);
    }

    #[test]
    fn group_orphans_of_nothing_is_empty() {
        assert!(group_orphans(&[]).unwrap().is_empty());
    }

    #[test]
    fn salvage_rejects_a_btree_node_with_a_wrong_subtype() {
        // A block whose type is BTREE_NODE but whose subtype is OMAP (not
        // FSTREE) must not be salvaged. Replacing the guard's `||` with
        // `&&` would only reject blocks that fail BOTH conditions, so this
        // node — which fails only the subtype check — would be returned
        // with bogus records.
        let records = [inode_record(7)];
        let mut block = fs_leaf(&records, false, false);
        // o_type BTREE_NODE (0x03), o_subtype OMAP (0x0B) instead of FSTREE.
        block[0x18..0x1C].copy_from_slice(&(OBJ_PHYSICAL | 0x03).to_le_bytes());
        block[0x1C..0x20].copy_from_slice(&0x0Bu32.to_le_bytes());
        let csum = checksum::fletcher64(&block[8..]);
        block[..8].copy_from_slice(&csum.to_le_bytes());

        let result = salvage_block(&block, 900).unwrap();
        assert!(
            result.is_none(),
            "BtreeNode with non-FsTree subtype must not be salvaged, got {result:?}"
        );
    }

    /// An xattr record with an embedded value, keyed off `obj_id`.
    fn xattr_record(obj_id: u64, name: &str, value: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use crate::xattr::{J_XATTR_VAL_HEADER_SIZE, XattrFlags};
        let mut key = ((u64::from(JObjType::Xattr.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        let name_with_nul_len =
            u16::try_from(name.len() + 1).expect("the test fixture value fits in u16");
        key.extend_from_slice(&name_with_nul_len.to_le_bytes());
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        let mut val = Vec::with_capacity(J_XATTR_VAL_HEADER_SIZE + value.len());
        val.extend_from_slice(&XattrFlags::DATA_EMBEDDED.bits().to_le_bytes());
        val.extend_from_slice(
            &u16::try_from(value.len())
                .expect("the test fixture value fits in u16")
                .to_le_bytes(),
        );
        val.extend_from_slice(value);
        (key, val)
    }

    #[test]
    fn group_orphans_collects_xattr_records() {
        // Deleting the Xattr match arm in `group_orphans` would drop xattr
        // records on the floor; the candidate would have an empty xattrs
        // vector even when an xattr record was recovered.
        let (inode_key, inode_val) = inode_record_full(9, 2, 9, &[]);
        let (xattr_key, xattr_val) = xattr_record(9, "com.apple.fi", b"meta");
        let node = OrphanedNode {
            block: 700,
            records: vec![record(inode_key, inode_val), record(xattr_key, xattr_val)],
        };
        let recovered = group_orphans(&[node]).unwrap();
        assert_eq!(recovered.len(), 1);
        let obj = &recovered[0];
        assert_eq!(obj.obj_id, 9);
        assert_eq!(obj.xattrs.len(), 1, "xattr record must be attached");
        assert_eq!(obj.xattrs[0].name, "com.apple.fi");
    }

    // --- scan_unallocated against a synthetic space manager ---------------

    /// Builds a space-manager block describing one fully-free chunk of
    /// `chunk_blocks` blocks.
    fn spaceman_block(
        block_size: u32,
        blocks_per_chunk: u32,
        chunk_count: u64,
        cib_addrs: &[u64],
    ) -> Vec<u8> {
        // Mirror the private layout constants from `space_manager.rs`.
        const SM_DEV_OFFSET: usize = OBJ_PHYS_SIZE + 16; // 48
        const SPACEMAN_DEVICE_SIZE: usize = 48;
        const SD_COUNT: usize = 2;
        let mut b = vec![0u8; block_size as usize];
        b[0x20..0x24].copy_from_slice(&block_size.to_le_bytes());
        b[0x24..0x28].copy_from_slice(&blocks_per_chunk.to_le_bytes());
        b[0x28..0x2C].copy_from_slice(&100u32.to_le_bytes()); // chunks_per_cib
        let dev = SM_DEV_OFFSET;
        b[dev..dev + 8].copy_from_slice(&(chunk_count * u64::from(blocks_per_chunk)).to_le_bytes());
        b[dev + 8..dev + 16].copy_from_slice(&chunk_count.to_le_bytes());
        b[dev + 16..dev + 20].copy_from_slice(
            &u32::try_from(cib_addrs.len())
                .expect("the test fixture value fits in u32")
                .to_le_bytes(),
        );
        let free = chunk_count * u64::from(blocks_per_chunk);
        b[dev + 24..dev + 32].copy_from_slice(&free.to_le_bytes());
        let addr_off = SM_DEV_OFFSET + SD_COUNT * SPACEMAN_DEVICE_SIZE;
        b[dev + 32..dev + 36].copy_from_slice(
            &u32::try_from(addr_off)
                .expect("the test fixture value fits in u32")
                .to_le_bytes(),
        );
        for (i, &addr) in cib_addrs.iter().enumerate() {
            b[addr_off + i * 8..addr_off + i * 8 + 8].copy_from_slice(&addr.to_le_bytes());
        }
        b
    }

    /// Builds a chunk-info block holding one chunk with `free` free blocks,
    /// no bitmap (uniformly free if `free == chunk_blocks`).
    fn cib_block(chunk_blocks: u32, free: u32) -> Vec<u8> {
        const CIB_CHUNK_INFO_OFFSET: usize = OBJ_PHYS_SIZE + 8; // 40
        let mut b = vec![0u8; BLK];
        b[OBJ_PHYS_SIZE + 4..OBJ_PHYS_SIZE + 8].copy_from_slice(&1u32.to_le_bytes());
        let ci = CIB_CHUNK_INFO_OFFSET;
        b[ci + 16..ci + 20].copy_from_slice(&chunk_blocks.to_le_bytes());
        b[ci + 20..ci + 24].copy_from_slice(&free.to_le_bytes());
        b[ci + 24..ci + 32].copy_from_slice(&0i64.to_le_bytes()); // no bitmap
        b
    }

    #[test]
    fn scan_unallocated_returns_orphans_inside_the_main_device_range() {
        // Five-block device, every block free; an orphan catalog leaf lives
        // at block 3. The scan must surface it.
        //
        // Killed mutants:
        //   * `scan_unallocated -> Ok(vec![])` — returning empty here is
        //     impossible when a valid orphan exists in the scanned range.
        //   * `>= with <` on the device-bound check — flipping the break
        //     condition would terminate the loop before any block is read.
        let sm_block = spaceman_block(
            u32::try_from(BLK).expect("the test fixture value fits in u32"),
            8,
            1,
            &[1],
        );
        let cib = cib_block(8, 8); // one uniformly-free chunk of 8 blocks
        let mut image = sm_block;
        image.extend(cib); // block 1: cib (only read on bitmap scans)
        image.extend(vec![0u8; BLK]); // block 2: pad
        // Block 3: a checksum-valid orphaned catalog leaf with one record.
        let records = [inode_record(42)];
        let mut orphan = fs_leaf(&records, false, true);
        let csum = checksum::fletcher64(&orphan[8..]);
        orphan[..8].copy_from_slice(&csum.to_le_bytes());
        image.extend(orphan); // block 3
        image.extend(vec![0u8; BLK]); // pad to ensure block 3 is readable

        let sm = SpaceManager::parse(image[..BLK].to_vec()).unwrap();
        let mut reader = Cursor::new(image);
        let found = scan_unallocated(&mut reader, &sm, 3, 4).unwrap();
        assert_eq!(found.len(), 1, "the orphan at block 3 must be salvaged");
        assert_eq!(found[0].block, 3);
        assert_eq!(found[0].records[0].key_header.obj_id, 42);
    }

    #[test]
    fn recovery_without_memory_is_an_error() {
        let (xattr_key, xattr_value) = xattr_record(9, "user.a", b"value");
        let (inode_key, inode_value) = inode_record_full(9, 2, 77, &[]);
        let (name_key, name_value) = drec(2, "gone.txt", 9, 8);
        let (extent_key, extent_value) = file_extent_record(77, 0, 4096, 60);
        let node = OrphanedNode {
            block: 500,
            records: vec![
                record(xattr_key, xattr_value),
                record(inode_key, inode_value),
                record(name_key, name_value),
                record(extent_key, extent_value),
            ],
        };
        let complete = group_orphans(core::slice::from_ref(&node)).unwrap();
        let (live, snap, image) = two_catalogs(
            &[inode_record(2)],
            &[
                inode_record(2),
                drec(2, "gone.txt", 9, 8),
                inode_record_full(9, 2, 9, &[]),
            ],
        );
        fsmnt_testkit::fail_each_allocation(
            || Cursor::new(image.clone()),
            |mut reader| {
                // A lack of memory must not look like a damaged record.
                let found = group_orphans(core::slice::from_ref(&node))?;
                assert_eq!(found[0].has_inode(), complete[0].has_inode());
                assert_eq!(found[0].xattrs, complete[0].xattrs);
                let deleted = diff_snapshot(&mut reader, &live, &snap, 1000)?;
                assert_eq!(deleted[0].path, ["gone.txt"]);
                Ok(())
            },
            |error| matches!(error, ApfsError::OutOfMemory),
        );
    }
}
