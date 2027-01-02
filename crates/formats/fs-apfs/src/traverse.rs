//! Volume traversal — path resolution, directory walking, and the
//! `fsmnt-parser-core` traversal-trait integration.
//!
//! A [`Volume`] ties a volume superblock to its object map and catalog,
//! exposing absolute-path resolution and a directory tree that plugs into
//! [`fsmnt_parser_core::traverse::walk_dir`].
//!
//! Apple File System Reference, `06-volumes.md`, `07-file-system-objects.md`.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_lossy_string, try_to_string};
use fsmnt_parser_core::traverse::{EntryKind, FsDirEntry, FsDirectory, FsId};

use crate::apfs::Apfs;
use crate::catalog::Catalog;
use crate::checkpoint::read_block;
use crate::directory::{DirEntry, DirEntryType, Directory, NameComparison};
use crate::error::{ApfsError, Result};
use crate::fext::FextTree;
use crate::inode::{Inode, ROOT_DIR_INO_NUM};
use crate::io::{Read, Seek};
use crate::omap::Omap;
use crate::sealed::{IntegrityMeta, SealVerification, verify_file_hashes};
use crate::snapshot::Snapshot;
use crate::types::{Oid, Xid};
use crate::volume::ApfsSuperblock;
use crate::xattr::Xattr;

/// The extended-attribute name holding a symbolic link's target.
pub const SYMLINK_XATTR_NAME: &str = "com.apple.fs.symlink";

/// A mounted APFS volume — the live volume, or a read-only point-in-time
/// snapshot view (see [`Volume::snapshot`]).
#[derive(Debug, Clone)]
pub struct Volume {
    catalog: Catalog,
    block_size: u32,
    cmp: NameComparison,
    /// The volume's object map, retained to resolve the snapshot-metadata
    /// tree on demand.
    omap: Omap,
    /// Object id of the volume's snapshot-metadata tree.
    snap_meta_tree_oid: Oid,
    is_snap_meta_tree_physical: bool,
    /// Object id of the volume's integrity-metadata object; zero when
    /// the volume is not sealed.
    integrity_meta_oid: Oid,
    /// Physical block address of the volume's file-extent tree; zero when
    /// the volume is not sealed. Sealed volumes keep file extents here
    /// rather than as catalog `FILE_EXTENT` records.
    fext_tree_oid: Oid,
    /// The transaction the catalog is bound to.
    xid: Xid,
    /// The snapshot this view reflects, or `None` for the live volume. A
    /// snapshot view is read-only and carries the snapshot's provenance.
    snapshot: Option<Snapshot>,
}

impl Volume {
    /// Opens volume `index` of a mounted container.
    ///
    /// Reads the volume superblock and its (physical) object map, and builds
    /// the catalog handle for the volume's file-system tree.
    ///
    /// # Errors
    ///
    /// Propagates parsing and I/O errors.
    // Building a synthetic APFS container superblock for every flag
    // permutation (case-insensitive × normalization-insensitive) needs
    // the entire container/checkpoint stack; the `hashed = ci || ni`
    // disjunction is covered by `fixture.rs` against real images.
    #[cfg_attr(test, mutants::skip)]
    pub fn open<T: Read + Seek>(apfs: &Apfs, reader: &mut T, index: usize) -> Result<Self> {
        let superblock = apfs.volume(reader, index)?;
        let block_size = apfs.block_size();
        let omap_block = read_block(reader, block_size, superblock.omap_oid.0)?;
        let omap = Omap::parse(&omap_block)?;
        let xid = apfs.transaction_xid();
        let catalog = Catalog::new(superblock.root_tree_oid, omap.clone(), block_size, xid);
        // Hashed directory-entry keys are used on case-insensitive or
        // normalization-insensitive volumes; case folding is applied only
        // on a case-insensitive volume.
        let cmp = NameComparison {
            hashed: superblock.is_case_insensitive() || superblock.is_normalization_insensitive(),
            case_insensitive: superblock.is_case_insensitive(),
        };
        Ok(Self {
            catalog,
            block_size,
            cmp,
            omap,
            snap_meta_tree_oid: superblock.snap_meta_tree_oid,
            is_snap_meta_tree_physical: superblock.is_snap_meta_tree_physical,
            integrity_meta_oid: superblock.integrity_meta_oid,
            fext_tree_oid: superblock.fext_tree_oid,
            xid,
            snapshot: None,
        })
    }

    /// The snapshot this view reflects, or `None` for the live volume.
    ///
    /// A snapshot view is a read-only point-in-time copy; the returned
    /// [`Snapshot`] carries its name, transaction id, and timestamps.
    #[must_use]
    pub fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// Whether this handle is a snapshot view rather than the live volume.
    #[must_use]
    pub fn is_snapshot(&self) -> bool {
        self.snapshot.is_some()
    }

    /// Enumerates the volume's snapshots, newest records last.
    ///
    /// Returns an empty list when the volume has no snapshots.
    ///
    /// # Errors
    ///
    /// Propagates snapshot-metadata-tree walk and parsing errors.
    pub fn snapshots<T: Read + Seek>(&self, reader: &mut T) -> Result<Vec<Snapshot>> {
        let (root, block_size) = (self.snap_meta_tree_oid, self.block_size);
        let tree = if self.is_snap_meta_tree_physical {
            Catalog::physical(root, block_size)
        } else {
            Catalog::new(root, self.omap.clone(), block_size, self.xid)
        };
        Snapshot::list(&tree, reader)
    }

    /// Opens `snapshot` as a read-only point-in-time [`Volume`] view.
    ///
    /// The snapshot's volume superblock locates its root file-system tree; the catalog is bound to the snapshot's
    /// transaction id, so catalog, extent, and metadata lookups resolve
    /// the snapshot state — including files since deleted from the live
    /// volume.
    ///
    /// # Errors
    ///
    /// Propagates I/O and parsing errors.
    pub fn open_snapshot<T: Read + Seek>(
        &self,
        reader: &mut T,
        snapshot: &Snapshot,
    ) -> Result<Self> {
        let sb_block = read_block(reader, self.block_size, snapshot.sblock_oid)?;
        let superblock = ApfsSuperblock::parse(&sb_block)?;
        // The object map of the volume has the versions of all snapshots.
        let omap = self.omap.clone();
        let xid = Xid(snapshot.xid);
        let catalog = Catalog::new(superblock.root_tree_oid, omap.clone(), self.block_size, xid);
        Ok(Self {
            catalog,
            block_size: self.block_size,
            cmp: self.cmp,
            omap,
            snap_meta_tree_oid: superblock.snap_meta_tree_oid,
            is_snap_meta_tree_physical: superblock.is_snap_meta_tree_physical,
            integrity_meta_oid: superblock.integrity_meta_oid,
            fext_tree_oid: superblock.fext_tree_oid,
            xid,
            snapshot: Some(Snapshot {
                name: try_to_string(&snapshot.name)?,
                ..*snapshot
            }),
        })
    }

    /// Opens the snapshot named `name` as a read-only [`Volume`] view.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotFound`] when no snapshot has that name, and
    /// propagates I/O and parsing errors.
    pub fn open_snapshot_by_name<T: Read + Seek>(
        &self,
        reader: &mut T,
        name: &str,
    ) -> Result<Self> {
        let snapshot = self
            .snapshots(reader)?
            .into_iter()
            .find(|snapshot| snapshot.name == name)
            .ok_or(ApfsError::NotFound { what: "snapshot" })?;
        self.open_snapshot(reader, &snapshot)
    }

    /// Verifies the volume's seal end to end.
    ///
    /// A volume with no integrity-metadata object is reported
    /// [`SealVerification::NotSealed`] without error. Otherwise the
    /// integrity metadata is read; an already-broken seal is reported
    /// [`SealVerification::SealBroken`]. A live sealed volume has every
    /// file-data hash checked, and the [`SealVerification::Verified`]
    /// report lists any mismatches.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotFound`] when the integrity-metadata object
    /// cannot be resolved, and propagates parsing and I/O errors.
    pub fn verify_seal<T: Read + Seek>(&self, reader: &mut T) -> Result<SealVerification> {
        if self.integrity_meta_oid.0 == 0 {
            return Ok(SealVerification::NotSealed);
        }
        let resolved = self
            .omap
            .resolve(reader, self.block_size, self.integrity_meta_oid, self.xid)?
            .ok_or(ApfsError::NotFound {
                what: "integrity-metadata object",
            })?;
        let addr = resolved.paddr.as_block().ok_or(ApfsError::Malformed {
            structure: "omap_val_t",
            reason: "integrity-metadata address is not a valid block",
        })?;
        let integrity = IntegrityMeta::parse(&read_block(reader, self.block_size, addr)?)?;
        if integrity.is_seal_broken() {
            return Ok(SealVerification::SealBroken);
        }
        // A sealed volume keeps file extents in the file-extent tree, not
        // as catalog `FILE_EXTENT` records; the verifier reads through it.
        let fext = FextTree::new(self.fext_tree_oid.0);
        let report = verify_file_hashes(&self.catalog, &fext, reader, &integrity, self.block_size)?;
        Ok(SealVerification::Verified(report))
    }

    /// The volume's catalog handle.
    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The volume's directory-name comparison mode.
    #[must_use]
    pub fn name_comparison(&self) -> NameComparison {
        self.cmp
    }

    /// Reads the inode of `obj_id`.
    ///
    /// # Errors
    ///
    /// Propagates catalog-walk errors; returns `Ok(None)` when the object has
    /// no inode record.
    pub fn inode<T: Read + Seek>(&self, reader: &mut T, obj_id: u64) -> Result<Option<Inode>> {
        Inode::lookup(&self.catalog, reader, obj_id)
    }

    /// Resolves an absolute path to its object identifier.
    ///
    /// Each component is resolved by an exact-name directory lookup. A
    /// symbolic link encountered mid-path is **not** followed — the link's
    /// own object id is returned for that component — so resolution cannot
    /// loop.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotFound`] when a path component does not exist.
    pub fn resolve_path<T: Read + Seek>(&self, reader: &mut T, path: &str) -> Result<u64> {
        let mut current = ROOT_DIR_INO_NUM;
        for component in path.split('/').filter(|c| !c.is_empty()) {
            let dir = Directory::new(&self.catalog, current, self.cmp);
            let entry = dir.lookup(reader, component)?.ok_or(ApfsError::NotFound {
                what: "path component",
            })?;
            current = entry.file_id;
        }
        Ok(current)
    }

    /// Reads a symbolic link's target path.
    ///
    /// APFS stores the target in the `com.apple.fs.symlink` extended
    /// attribute.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotFound`] when the inode has no symlink xattr.
    pub fn read_symlink<T: Read + Seek>(&self, reader: &mut T, inode_id: u64) -> Result<String> {
        for xattr in Xattr::list(&self.catalog, reader, inode_id)? {
            if xattr.name == SYMLINK_XATTR_NAME {
                let raw = xattr.read(&self.catalog, reader, self.block_size)?;
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                return Ok(try_lossy_string(&raw[..end])?);
            }
        }
        Err(ApfsError::NotFound {
            what: "symbolic-link target",
        })
    }

    /// Lists the entries of the directory with object identifier `dir_id`.
    ///
    /// # Errors
    ///
    /// Propagates catalog-walk and record-parsing errors.
    pub fn read_dir<T: Read + Seek>(&self, reader: &mut T, dir_id: u64) -> Result<Vec<DirEntry>> {
        Directory::new(&self.catalog, dir_id, self.cmp).entries(reader)
    }

    /// Returns the volume's root directory as a traversal handle, usable with
    /// [`fsmnt_parser_core::traverse::walk_dir`].
    #[must_use]
    pub fn root(&self) -> ApfsDir<'_> {
        ApfsDir {
            catalog: &self.catalog,
            dir_id: ROOT_DIR_INO_NUM,
            cmp: self.cmp,
        }
    }
}

/// Maps an APFS directory-entry type to a filesystem-agnostic [`EntryKind`].
fn entry_kind(file_type: DirEntryType) -> EntryKind {
    match file_type {
        DirEntryType::Directory => EntryKind::Directory,
        DirEntryType::Regular => EntryKind::File,
        DirEntryType::Symlink => EntryKind::Symlink,
        DirEntryType::Fifo => EntryKind::Fifo,
        DirEntryType::CharDevice => EntryKind::CharDevice,
        DirEntryType::BlockDevice => EntryKind::BlockDevice,
        DirEntryType::Socket => EntryKind::Socket,
        DirEntryType::Unknown | DirEntryType::Whiteout | DirEntryType::Other(_) => EntryKind::Other,
    }
}

/// An APFS directory as a `fsmnt-parser-core` traversal handle.
#[derive(Debug, Clone)]
pub struct ApfsDir<'a> {
    catalog: &'a Catalog,
    dir_id: u64,
    cmp: NameComparison,
}

/// One entry of an [`ApfsDir`], as a `fsmnt-parser-core` traversal entry.
#[derive(Debug, Clone)]
pub struct ApfsTraversalEntry<'a> {
    catalog: &'a Catalog,
    cmp: NameComparison,
    entry: DirEntry,
}

impl<'a, R: Read + Seek> FsDirEntry<R> for ApfsTraversalEntry<'a> {
    type Error = ApfsError;
    type Dir = ApfsDir<'a>;

    fn kind(&self) -> EntryKind {
        entry_kind(self.entry.file_type)
    }

    fn name_bytes(&self) -> &[u8] {
        self.entry.name.as_bytes()
    }

    fn id(&self) -> Option<FsId> {
        Some(FsId(self.entry.file_id))
    }

    fn open_dir(&self, _reader: &mut R) -> Result<Option<ApfsDir<'a>>> {
        if self.entry.file_type == DirEntryType::Directory {
            Ok(Some(ApfsDir {
                catalog: self.catalog,
                dir_id: self.entry.file_id,
                cmp: self.cmp,
            }))
        } else {
            Ok(None)
        }
    }
}

/// An iterator over an [`ApfsDir`]'s entries.
#[derive(Debug)]
pub struct ApfsEntryIter<'a> {
    catalog: &'a Catalog,
    cmp: NameComparison,
    entries: alloc::vec::IntoIter<DirEntry>,
}

impl<'a> fsmnt_parser_core::iter::FsTryIteratorType for ApfsEntryIter<'a> {
    type Error = ApfsError;
    type Item<'b> = ApfsTraversalEntry<'a>;
}

impl<'a, R: Read + Seek> fsmnt_parser_core::iter::FsTryIterator<R> for ApfsEntryIter<'a> {
    fn try_next(&mut self, _reader: &mut R) -> Result<Option<ApfsTraversalEntry<'a>>> {
        Ok(self.entries.next().map(|entry| ApfsTraversalEntry {
            catalog: self.catalog,
            cmp: self.cmp,
            entry,
        }))
    }
}

impl<'a, R: Read + Seek> FsDirectory<R> for ApfsDir<'a> {
    type Error = ApfsError;
    type EntryIter = ApfsEntryIter<'a>;

    fn entries(&mut self, reader: &mut R) -> Result<ApfsEntryIter<'a>> {
        let entries = Directory::new(self.catalog, self.dir_id, self.cmp).entries(reader)?;
        Ok(ApfsEntryIter {
            catalog: self.catalog,
            cmp: self.cmp,
            entries: entries.into_iter(),
        })
    }

    fn id(&self) -> Option<FsId> {
        Some(FsId(self.dir_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{JObjType, OBJ_TYPE_SHIFT};
    use crate::directory::J_DREC_LEN_MASK;
    use crate::test_image::{BLK, catalog_at, catalog_leaf, omap_phys, omap_tree_of, volume_image};
    use crate::types::{Oid, Xid};
    use fsmnt_parser_core::traverse::{FsIdSet, walk_dir};
    use fsmnt_testkit::Cursor;

    fn drec(dir_id: u64, name: &str, child: u64, file_type: u16) -> (Vec<u8>, Vec<u8>) {
        let mut key = ((u64::from(JObjType::DirRec.as_value()) << OBJ_TYPE_SHIFT) | dir_id)
            .to_le_bytes()
            .to_vec();
        let len = u32::try_from(name.len()).expect("the test fixture value fits in u32") + 1;
        key.extend_from_slice(&(len & J_DREC_LEN_MASK).to_le_bytes());
        key.extend_from_slice(name.as_bytes());
        key.push(0);
        let mut value = vec![0u8; 18];
        value[0..8].copy_from_slice(&child.to_le_bytes());
        value[16..18].copy_from_slice(&file_type.to_le_bytes());
        (key, value)
    }

    /// A volume: root (2) holds dir "sub" (10) and file "a.txt" (11);
    /// "sub" holds file "b.txt" (12).
    fn volume() -> (Volume, Cursor<Vec<u8>>) {
        let leaf = catalog_leaf(&[
            drec(2, "sub", 10, 4),
            drec(2, "a.txt", 11, 8),
            drec(10, "b.txt", 12, 8),
        ]);
        let image = volume_image(200, leaf);
        let omap = Omap::parse(&image[..BLK]).unwrap();
        let catalog = catalog_at(&image, 200);
        let volume = Volume {
            catalog,
            block_size: u32::try_from(BLK).expect("the test fixture value fits in u32"),
            cmp: NameComparison {
                hashed: true,
                case_insensitive: true,
            },
            omap,
            snap_meta_tree_oid: Oid(0),
            is_snap_meta_tree_physical: false,
            integrity_meta_oid: Oid(0),
            fext_tree_oid: Oid(0),
            xid: Xid(1),
            snapshot: None,
        };
        (volume, Cursor::new(image))
    }

    #[test]
    fn resolves_an_absolute_path() {
        let (vol, mut reader) = volume();
        assert_eq!(vol.resolve_path(&mut reader, "/sub").unwrap(), 10);
        assert_eq!(vol.resolve_path(&mut reader, "/sub/b.txt").unwrap(), 12);
        assert_eq!(vol.resolve_path(&mut reader, "/").unwrap(), 2);
    }

    #[test]
    fn missing_path_component_is_a_typed_error() {
        let (vol, mut reader) = volume();
        assert!(matches!(
            vol.resolve_path(&mut reader, "/sub/nope"),
            Err(ApfsError::NotFound { .. })
        ));
    }

    #[test]
    fn read_dir_lists_a_directory_by_id() {
        let (vol, mut reader) = volume();
        let mut names: Vec<String> = vol
            .read_dir(&mut reader, 2)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        assert_eq!(names, ["a.txt", "sub"]);
        // The "sub" directory holds a single child.
        let sub = vol.read_dir(&mut reader, 10).unwrap();
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].name, "b.txt");
    }

    #[test]
    fn walk_dir_enumerates_the_tree() {
        let (vol, mut reader) = volume();
        let mut root = vol.root();
        let mut seen = FsIdSet::new();
        let mut names = Vec::new();
        walk_dir(
            &mut reader,
            &mut root,
            &mut seen,
            &mut |entry: ApfsTraversalEntry<'_>| {
                names.push(entry.entry.name.clone());
            },
        )
        .unwrap();
        names.sort();
        assert_eq!(names, ["a.txt", "b.txt", "sub"]);
    }

    // --- Snapshot views ---------------------------------------------------

    /// An `apfs_superblock_t` block naming its object map and root tree.
    fn apfs_superblock(omap_oid: u64, root_tree_oid: u64) -> Vec<u8> {
        let mut b = vec![0u8; BLK];
        b[0x18..0x1C].copy_from_slice(&0x0000_000Du32.to_le_bytes()); // FS object type
        b[0x20..0x24].copy_from_slice(b"APSB"); // apfs_magic
        b[0x80..0x88].copy_from_slice(&omap_oid.to_le_bytes());
        b[0x88..0x90].copy_from_slice(&root_tree_oid.to_le_bytes());
        b
    }

    /// A `SNAP_METADATA` catalog record keyed by the snapshot's xid.
    fn snap_metadata_record(xid: u64, name: &str, sblock_oid: u64) -> (Vec<u8>, Vec<u8>) {
        let key = ((u64::from(JObjType::SnapMetadata.as_value()) << OBJ_TYPE_SHIFT) | xid)
            .to_le_bytes()
            .to_vec();
        let mut value = vec![0u8; 50];
        value[8..16].copy_from_slice(&sblock_oid.to_le_bytes()); // sblock_oid
        value[48..50].copy_from_slice(
            &(u16::try_from(name.len()).expect("the test fixture value fits in u16") + 1)
                .to_le_bytes(),
        );
        value.extend_from_slice(name.as_bytes());
        value.push(0);
        (key, value)
    }

    /// Builds a volume whose snapshot-metadata tree holds `snaps`, and an
    /// image carrying — for each snapshot — its superblock and a catalog leaf
    /// with one file `deleted.txt` (object id 11). The object map has both, as on a
    /// real volume, and the superblock of a snapshot names none.
    fn volume_with_snapshots(snaps: &[(u64, &str)]) -> (Volume, Cursor<Vec<u8>>) {
        // Blocks 0..3: the snapshot-metadata tree. Each snapshot then adds
        // two blocks: superblock, catalog leaf.
        let records: Vec<(Vec<u8>, Vec<u8>)> = snaps
            .iter()
            .enumerate()
            .map(|(i, &(xid, name))| {
                let sblock = 3 + (i as u64) * 2;
                snap_metadata_record(xid, name, sblock)
            })
            .collect();
        let mut places: Vec<_> = (4..)
            .step_by(2)
            .zip(snaps)
            .map(|(leaf, &(xid, _))| (200, xid, leaf))
            .collect();
        places.push((300, 1, 2));
        let mut image = omap_phys(1); // block 0: omap
        image.extend(omap_tree_of(&places)); // block 1: its tree
        image.extend(catalog_leaf(&records)); // block 2: snap-meta leaf
        for _ in snaps {
            image.extend(apfs_superblock(0, 200)); // superblock
            image.extend(catalog_leaf(&[drec(2, "deleted.txt", 11, 8)]));
        }
        let omap = Omap::parse(&image[..BLK]).unwrap();
        let catalog = catalog_at(&image, 300);
        let volume = Volume {
            catalog,
            block_size: u32::try_from(BLK).expect("the test fixture value fits in u32"),
            cmp: NameComparison {
                hashed: true,
                case_insensitive: true,
            },
            omap,
            snap_meta_tree_oid: Oid(300),
            is_snap_meta_tree_physical: false,
            integrity_meta_oid: Oid(0),
            fext_tree_oid: Oid(0),
            xid: Xid(1),
            snapshot: None,
        };
        (volume, Cursor::new(image))
    }

    #[test]
    fn lists_volume_snapshots() {
        let (vol, mut reader) = volume_with_snapshots(&[(1000, "before"), (2000, "after")]);
        let snaps = vol.snapshots(&mut reader).unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].name, "before");
        assert_eq!(snaps[0].xid, 1000);
        assert_eq!(snaps[1].name, "after");
    }

    #[test]
    fn volume_with_no_snapshots_lists_none() {
        let (vol, mut reader) = volume_with_snapshots(&[]);
        assert_eq!(vol.snapshots(&mut reader).unwrap(), [] as [Snapshot; 0]);
        assert!(matches!(
            vol.open_snapshot_by_name(&mut reader, "any"),
            Err(ApfsError::NotFound { .. })
        ));
    }

    #[test]
    fn opens_a_snapshot_as_a_read_only_view() {
        let (vol, mut reader) = volume_with_snapshots(&[(1000, "snap1")]);
        let snap_vol = vol.open_snapshot_by_name(&mut reader, "snap1").unwrap();
        // The view is marked as a snapshot and carries its provenance.
        assert!(snap_vol.is_snapshot());
        let provenance = snap_vol.snapshot().expect("snapshot provenance");
        assert_eq!(provenance.name, "snap1");
        assert_eq!(provenance.xid, 1000);
        // A file in the snapshot tree resolves through the view — this is
        // how a file deleted from the live volume stays reachable.
        assert_eq!(
            snap_vol.resolve_path(&mut reader, "/deleted.txt").unwrap(),
            11
        );
    }

    #[test]
    fn missing_snapshot_is_a_typed_error() {
        let (vol, mut reader) = volume_with_snapshots(&[(1000, "snap1")]);
        assert!(matches!(
            vol.open_snapshot_by_name(&mut reader, "nonexistent"),
            Err(ApfsError::NotFound { .. })
        ));
        // The live volume itself is not a snapshot view.
        assert!(!vol.is_snapshot());
        assert!(vol.snapshot().is_none());
    }

    #[test]
    fn verify_seal_reports_an_unsealed_volume() {
        // The test volume has no integrity-metadata object.
        let (vol, mut reader) = volume();
        assert!(matches!(
            vol.verify_seal(&mut reader).unwrap(),
            SealVerification::NotSealed
        ));
    }

    /// `j_inode_val_t`: a minimal 92-byte inode record carrying the mode.
    fn inode_value(mode: u16) -> Vec<u8> {
        let mut v = vec![0u8; 92];
        v[0x50..0x52].copy_from_slice(&mode.to_le_bytes());
        v
    }

    fn inode_record(obj_id: u64, mode: u16) -> (Vec<u8>, Vec<u8>) {
        let key = ((u64::from(JObjType::Inode.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        (key, inode_value(mode))
    }

    /// An `XATTR` record keyed by `(obj_id, name)` carrying an
    /// `XF_DATA_EMBEDDED` (0x0002) value of `data`.
    fn xattr_record(obj_id: u64, name: &str, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut key = ((u64::from(JObjType::Xattr.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        let bytes = name.as_bytes();
        key.extend_from_slice(
            &(u16::try_from(bytes.len()).expect("the test fixture value fits in u16") + 1)
                .to_le_bytes(),
        );
        key.extend_from_slice(bytes);
        key.push(0);
        // value: flags(u16) = 0x0002 (XF_DATA_EMBEDDED), xdata_len(u16), data.
        let mut value = Vec::new();
        value.extend_from_slice(&0x0002u16.to_le_bytes());
        value.extend_from_slice(
            &u16::try_from(data.len())
                .expect("the test fixture value fits in u16")
                .to_le_bytes(),
        );
        value.extend_from_slice(data);
        (key, value)
    }

    /// A volume rooted at inode 2 with one regular-file inode `5` and an
    /// `XF_DATA_EMBEDDED` `com.apple.fs.symlink` xattr targeting
    /// `target_path` (with an embedded NUL terminator so the parser's
    /// position-lookup is exercised). A second xattr precedes the symlink
    /// one so the iteration must skip past it.
    fn symlink_volume(target_path: &str) -> (Volume, Cursor<Vec<u8>>) {
        // Records: a precursor xattr (non-symlink), the symlink xattr, and
        // an inode so `Volume::inode` resolves. Keys are sorted by the
        // catalog comparator (object id, then kind, then sub-key); use
        // ids/types whose sorted order is stable for our test.
        let mut symlink_bytes = target_path.as_bytes().to_vec();
        symlink_bytes.push(0); // trailing NUL stored on disk
        symlink_bytes.extend_from_slice(b"trailing-junk"); // bytes after NUL
        let records = {
            let mut r = vec![
                inode_record(5, 0o120_755),
                xattr_record(5, "com.apple.fs.symlink", &symlink_bytes),
                xattr_record(5, "com.apple.zzz.other", b"unused"),
            ];
            // Catalog requires records sorted by binary key order; sort.
            r.sort_by(|a, b| a.0.cmp(&b.0));
            r
        };
        let leaf = catalog_leaf(&records);
        let image = volume_image(200, leaf);
        let omap = Omap::parse(&image[..BLK]).unwrap();
        let catalog = catalog_at(&image, 200);
        let volume = Volume {
            catalog,
            block_size: u32::try_from(BLK).expect("the test fixture value fits in u32"),
            cmp: NameComparison {
                hashed: false,
                case_insensitive: false,
            },
            omap,
            snap_meta_tree_oid: Oid(0),
            is_snap_meta_tree_physical: false,
            integrity_meta_oid: Oid(0),
            fext_tree_oid: Oid(0),
            xid: Xid(1),
            snapshot: None,
        };
        (volume, Cursor::new(image))
    }

    #[test]
    fn inode_lookup_returns_some_for_a_present_object() {
        // `Volume::inode` is a thin wrapper around `Inode::lookup`; the
        // mutant `-> Ok(None)` is killed by asserting it returns `Some`
        // for a present object id.
        let (vol, mut reader) = symlink_volume("/dev/null");
        let inode = vol.inode(&mut reader, 5).unwrap();
        let inode = inode.expect("inode 5 should resolve");
        // Mode 0o120_755 is a symlink in the file_type bits — exercises
        // the value-byte path so the lookup is doing real work, not just
        // returning a bare `Some(default)`.
        assert_eq!(inode.file_type(), crate::inode::FileType::Symlink);
    }

    #[test]
    fn read_symlink_returns_the_target_for_the_symlink_xattr() {
        // Covers the symlink-name lookup (`xattr.name == SYMLINK…`) and
        // the trailing-NUL terminator stripping (`b == 0`).
        let (vol, mut reader) = symlink_volume("/etc/hosts");
        let target = vol.read_symlink(&mut reader, 5).unwrap();
        assert_eq!(target, "/etc/hosts");
        // The `b == 0` check must stop at the NUL — if it were `!=`,
        // `position` would return `Some(0)` and the result would be
        // empty.
        assert_ne!(target, "");
        assert!(!target.contains('\0'));
    }

    #[test]
    fn read_symlink_with_no_xattr_is_not_found() {
        // Distinguishes the empty/“xyzzy” constant-return mutants from
        // the real read path: a volume with no xattr surfaces NotFound.
        let (vol, mut reader) = volume(); // has no xattrs at all
        let err = vol.read_symlink(&mut reader, 11).unwrap_err();
        assert!(
            matches!(err, ApfsError::NotFound { what }
                if what == "symbolic-link target"),
            "expected NotFound for missing symlink xattr, got {err:?}"
        );
    }

    #[test]
    fn traversal_entry_exposes_name_bytes_and_id() {
        use fsmnt_parser_core::traverse::{FsDirEntry, FsDirectory};
        let (vol, mut reader) = volume();
        let mut root = vol.root();
        // The root directory's id is the well-known root-inode number.
        assert_eq!(
            <ApfsDir<'_> as FsDirectory<Cursor<Vec<u8>>>>::id(&root),
            Some(FsId(ROOT_DIR_INO_NUM))
        );
        let mut iter = root.entries(&mut reader).unwrap();
        let mut found = std::collections::BTreeMap::<Vec<u8>, FsId>::new();
        while let Some(entry) = <ApfsEntryIter<'_> as fsmnt_parser_core::iter::FsTryIterator<
            Cursor<Vec<u8>>,
        >>::try_next(&mut iter, &mut reader)
        .unwrap()
        {
            let name = <ApfsTraversalEntry<'_> as FsDirEntry<Cursor<Vec<u8>>>>::name_bytes(&entry)
                .to_vec();
            let id = <ApfsTraversalEntry<'_> as FsDirEntry<Cursor<Vec<u8>>>>::id(&entry).unwrap();
            found.insert(name, id);
        }
        // The root holds "sub" (id 10) and "a.txt" (id 11) — name_bytes
        // and id must surface exactly those, not a leaked constant.
        assert_eq!(found.get(&b"sub"[..]).copied(), Some(FsId(10)));
        assert_eq!(found.get(&b"a.txt"[..]).copied(), Some(FsId(11)));
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn a_lookup_without_memory_is_an_error() {
        fsmnt_testkit::fail_each_allocation(
            volume,
            |(volume, mut reader)| {
                let id = volume.resolve_path(&mut reader, "/sub/b.txt")?;
                let file = crate::extent::File::open(&volume.catalog, &mut reader, id, 9)?;
                file.read_at(&mut reader, volume.block_size, 0, &mut [0; 9])?;
                let mut names = Vec::new();
                names.try_reserve(3)?;
                let mut seen = FsIdSet::new();
                walk_dir(
                    &mut reader,
                    &mut volume.root(),
                    &mut seen,
                    &mut |entry: ApfsTraversalEntry<'_>| names.push(entry.entry.file_id),
                )?;
                assert_eq!(names, [10, 12, 11]);
                volume.read_dir(&mut reader, 2)
            },
            |error| {
                matches!(error, ApfsError::OutOfMemory)
                    || matches!(error, ApfsError::Io(error) if fsmnt_testkit::is_out_of_memory(error))
            },
        );
    }

    #[test]
    fn a_lookup_needs_a_small_stack() {
        let (volume, mut reader) = volume();
        let (id, depth) =
            fsmnt_testkit::stack_depth(|| volume.resolve_path(&mut reader, "/sub/b.txt"));
        assert_eq!(id.unwrap(), 12);
        let limit = if cfg!(debug_assertions) { 64 } else { 8 } * 1024;
        assert!(depth < limit, "{depth}");
    }

    #[test]
    fn threads_read_one_volume_at_the_same_time() {
        let (volume, reader) = volume();
        let image = reader.into_inner();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let mut reader = crate::io::ReadCursor::new(&image);
                    for _ in 0..200 {
                        let id = volume.resolve_path(&mut reader, "/sub/b.txt");
                        assert_eq!(id.unwrap(), 12);
                    }
                });
            }
        });
    }
}
