//! Forensic synthesis — file timelines and clone-relationship maps.
//!
//! This module turns the parsed filesystem into the synthesized outputs an
//! analyst consumes: a chronological event timeline built from inode
//! timestamps, and a map of which files share physical extents (clones).
//!
//! Apple File System Reference, `07-file-system-objects.md`, `09-data-streams.md`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::catalog::{Catalog, JObjType};
use crate::clones::ClassifiedExtent;
use crate::directory::{DirEntry, DirEntryType};
use crate::error::{ApfsError, Result};
use crate::inode::{Inode, ROOT_DIR_INO_NUM};
use crate::io::{Read, Seek};
use crate::sorted::SortedRecords;
use crate::time::ApfsTimestamp;
use fsmnt_parser_core::memory::{sort_by, try_collect, try_push, try_to_string};

/// Maximum directory depth walked while building a timeline.
const MAX_TIMELINE_DEPTH: u32 = 256;

/// Which inode timestamp a timeline event records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampKind {
    /// The inode's creation time.
    Created,
    /// The inode's last content-modification time.
    Modified,
    /// The inode's last attribute-change time.
    Changed,
    /// The inode's last access time.
    Accessed,
}

/// One entry in a forensic timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    /// When the event occurred.
    pub time: ApfsTimestamp,
    /// Which timestamp the event came from.
    pub kind: TimestampKind,
    /// Object identifier of the inode.
    pub obj_id: u64,
    /// Absolute path of the inode within its volume.
    pub path: String,
}

/// Produces the four timeline events of one inode.
///
/// # Errors
///
/// Returns [`ApfsError::OutOfMemory`] without memory for the events.
pub fn inode_events(inode: &Inode, obj_id: u64, path: &str) -> Result<Vec<TimelineEvent>> {
    let mut events = Vec::new();
    push_events(&mut events, inode, obj_id, path)?;
    Ok(events)
}

fn push_events(
    events: &mut Vec<TimelineEvent>,
    inode: &Inode,
    obj_id: u64,
    path: &str,
) -> Result<()> {
    for (kind, time) in [
        (TimestampKind::Created, inode.created()),
        (TimestampKind::Modified, inode.modified()),
        (TimestampKind::Changed, inode.changed()),
        (TimestampKind::Accessed, inode.accessed()),
    ] {
        let event = TimelineEvent {
            time,
            kind,
            obj_id,
            path: try_to_string(path)?,
        };
        try_push(events, event)?;
    }
    Ok(())
}

/// Builds a chronological timeline of every inode reachable from a volume's
/// root directory.
///
/// `hashed` selects the directory-entry key form (see
/// [`Directory::new`](crate::directory::Directory::new)). Events are returned
/// sorted by time, then by object id.
///
/// The catalog is scanned exactly twice — once for inodes, once for directory
/// records — and the directory tree is then walked entirely in memory, so
/// timeline synthesis stays linear in the number of records.
///
/// # Errors
///
/// Propagates catalog-walk and parsing errors, and returns
/// [`ApfsError::Malformed`] when the directory tree is nested more deeply
/// than `MAX_TIMELINE_DEPTH` (a sign of a cycle in a malformed volume).
pub fn build_timeline<T: Read + Seek>(
    reader: &mut T,
    catalog: &Catalog,
    hashed: bool,
) -> Result<Vec<TimelineEvent>> {
    let mut inodes = SortedRecords::new();
    for record in catalog.records_of_kind(reader, JObjType::Inode)? {
        inodes.push(record.key_header.obj_id, Inode::parse(&record.value)?)?;
    }
    inodes.sort();
    let mut children = SortedRecords::new();
    for record in catalog.records_of_kind(reader, JObjType::DirRec)? {
        children.push(
            record.key_header.obj_id,
            DirEntry::from_record(&record, hashed)?,
        )?;
    }
    children.sort();

    let mut events = Vec::new();
    if let Some(root) = inodes.all(ROOT_DIR_INO_NUM).next_back() {
        push_events(&mut events, root, ROOT_DIR_INO_NUM, "/")?;
    }
    walk_timeline(&inodes, &children, &mut events)?;
    sort_by(&mut events, |a, b| {
        (a.time, a.obj_id, &a.path, a.kind as u8).cmp(&(b.time, b.obj_id, &b.path, b.kind as u8))
    });
    Ok(events)
}

/// Collects the timeline events of everything below the root directory, using
/// the in-memory inode and directory-entry indexes.
fn walk_timeline(
    inodes: &SortedRecords<u64, Inode>,
    children: &SortedRecords<u64, DirEntry>,
    events: &mut Vec<TimelineEvent>,
) -> Result<()> {
    // The directories that are still to do, with their depth. The last one comes
    // first, so a cycle gets to the depth limit at once.
    let mut pending = Vec::new();
    try_push(&mut pending, (ROOT_DIR_INO_NUM, String::new(), 0))?;
    while let Some((dir_id, prefix, depth)) = pending.pop() {
        if depth >= MAX_TIMELINE_DEPTH {
            return Err(ApfsError::Malformed {
                structure: "directory tree",
                reason: "directory nesting exceeds the timeline depth limit",
            });
        }
        for entry in children.all(dir_id) {
            let mut path = String::new();
            path.try_reserve_exact(prefix.len() + 1 + entry.name.len())?;
            path.push_str(&prefix);
            path.push('/');
            path.push_str(&entry.name);
            if let Some(inode) = inodes.all(entry.file_id).next_back() {
                push_events(events, inode, entry.file_id, &path)?;
            }
            if entry.file_type == DirEntryType::Directory {
                try_push(&mut pending, (entry.file_id, path, depth + 1))?;
            }
        }
    }
    Ok(())
}

/// A set of files that share a physical extent — copy-on-write clones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneSet {
    /// The physical block address the files share.
    pub physical_block: u64,
    /// Object identifiers of the files sharing the extent, in ascending order.
    pub members: Vec<u64>,
}

/// Builds a clone-relationship map from per-file classified extents.
///
/// Each input pair is a file's object id and the classification of its
/// extents (from [`classify_extents`](crate::clones::classify_extents)). Files
/// that share a physical extent with a reference count above one are grouped
/// into a [`CloneSet`].
///
/// # Errors
///
/// Returns [`ApfsError::OutOfMemory`] without memory for the map.
pub fn build_clone_map(files: &[(u64, Vec<ClassifiedExtent>)]) -> Result<Vec<CloneSet>> {
    // Each physical block with an object that uses it.
    let mut uses = Vec::new();
    for (obj_id, extents) in files {
        for extent in extents.iter().filter(|extent| extent.is_shared()) {
            try_push(&mut uses, (extent.extent.phys_block_num, *obj_id))?;
        }
    }
    sort_by(&mut uses, Ord::cmp);
    uses.dedup();

    let mut clone_sets = Vec::new();
    for users in uses.chunk_by(|(left, _), (right, _)| left == right) {
        if users.len() > 1 {
            let clone_set = CloneSet {
                physical_block: users[0].0,
                members: try_collect(users.iter().map(|(_, obj_id)| *obj_id))?,
            };
            try_push(&mut clone_sets, clone_set)?;
        }
    }
    Ok(clone_sets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{JObjType, OBJ_TYPE_SHIFT};
    use crate::directory::J_DREC_LEN_MASK;
    use crate::extent::FileExtent;
    use crate::inode::J_INODE_VAL_SIZE;
    use crate::test_image::{catalog_at, catalog_leaf, volume_image};
    use fsmnt_testkit::Cursor;

    fn inode_record(obj_id: u64, mode: u16, create: u64) -> (Vec<u8>, Vec<u8>) {
        let key = ((u64::from(JObjType::Inode.as_value()) << OBJ_TYPE_SHIFT) | obj_id)
            .to_le_bytes()
            .to_vec();
        let mut value = vec![0u8; J_INODE_VAL_SIZE];
        value[0x10..0x18].copy_from_slice(&create.to_le_bytes()); // create_time
        value[0x50..0x52].copy_from_slice(&mode.to_le_bytes()); // mode
        (key, value)
    }

    fn drec_record(dir_id: u64, name: &str, child: u64, file_type: u16) -> (Vec<u8>, Vec<u8>) {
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

    #[test]
    fn builds_a_sorted_timeline() {
        // Root (2) contains file "old.txt" (10) created at t=100 and
        // "new.txt" (11) created at t=300.
        let records = vec![
            inode_record(2, 0o040_755, 50),
            drec_record(2, "old.txt", 10, 8),
            inode_record(10, 0o100_644, 100),
            drec_record(2, "new.txt", 11, 8),
            inode_record(11, 0o100_644, 300),
        ];
        let image = volume_image(400, catalog_leaf(&records));
        let catalog = catalog_at(&image, 400);
        let mut reader = Cursor::new(image);

        let timeline = build_timeline(&mut reader, &catalog, true).unwrap();
        // Three inodes x four timestamps.
        assert_eq!(timeline.len(), 12);
        // Events are returned sorted ascending by time.
        assert!(timeline.windows(2).all(|w| w[0].time <= w[1].time));
        // Creation events carry the resolved paths.
        let created: Vec<_> = timeline
            .iter()
            .filter(|e| e.kind == TimestampKind::Created)
            .map(|e| (e.time.nanos(), e.path.as_str()))
            .collect();
        assert!(created.contains(&(100, "/old.txt")));
        assert!(created.contains(&(300, "/new.txt")));
    }

    #[test]
    fn timeline_walks_into_nested_directories() {
        // Root (2) holds subdir "sub" (20, file_type 4) and regular
        // "shallow.txt" (10, file_type 8). "sub" itself holds "deep.txt"
        // (30). The walk must:
        //   * recurse into 20 (kills the == / != mutant on file_type),
        //   * pass depth + 1 (a `-` mutant underflows u32 and panics).
        let records = vec![
            inode_record(2, 0o040_755, 50),
            drec_record(2, "shallow.txt", 10, 8),
            inode_record(10, 0o100_644, 100),
            drec_record(2, "sub", 20, 4),
            inode_record(20, 0o040_755, 150),
            drec_record(20, "deep.txt", 30, 8),
            inode_record(30, 0o100_644, 200),
        ];
        let image = volume_image(400, catalog_leaf(&records));
        let catalog = catalog_at(&image, 400);
        let mut reader = Cursor::new(image);

        let timeline = build_timeline(&mut reader, &catalog, true).unwrap();
        // 4 inodes (root, shallow, sub, deep) x 4 timestamps each.
        assert_eq!(timeline.len(), 16);
        // The deep child's resolved path proves the recursion happened.
        let deep_paths: Vec<_> = timeline
            .iter()
            .filter(|e| e.obj_id == 30 && e.kind == TimestampKind::Created)
            .map(|e| e.path.as_str())
            .collect();
        assert_eq!(deep_paths, vec!["/sub/deep.txt"]);
    }

    #[test]
    fn timeline_rejects_a_directory_cycle() {
        // Dir 2 contains entry "loop" pointing back to dir 2. The walk's
        // depth counter must keep growing — a `* 1` mutant on `depth + 1`
        // would leave depth at zero and recurse until the stack blows.
        let records = vec![inode_record(2, 0o040_755, 50), drec_record(2, "loop", 2, 4)];
        let image = volume_image(400, catalog_leaf(&records));
        let catalog = catalog_at(&image, 400);
        let mut reader = Cursor::new(image);

        assert!(matches!(
            build_timeline(&mut reader, &catalog, true),
            Err(ApfsError::Malformed { .. })
        ));
    }

    #[test]
    fn inode_events_yields_four_events() {
        let inode = Inode::parse(&[0u8; J_INODE_VAL_SIZE]).unwrap();
        let events = inode_events(&inode, 5, "/file").unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind, TimestampKind::Created);
        assert_eq!(events[3].kind, TimestampKind::Accessed);
    }

    /// A classified extent at `phys_block` with the given reference count.
    fn classified(phys_block: u64, refcnt: i32) -> ClassifiedExtent {
        ClassifiedExtent {
            extent: FileExtent {
                logical_addr: 0,
                length: 4096,
                phys_block_num: phys_block,
                crypto_id: 0,
            },
            refcnt: Some(refcnt),
        }
    }

    #[test]
    fn clone_map_groups_files_sharing_an_extent() {
        // Files 10 and 11 both reference shared block 500; file 12 has its
        // own exclusive block 600.
        let files = [
            (10u64, alloc::vec![classified(500, 2)]),
            (11u64, alloc::vec![classified(500, 2)]),
            (12u64, alloc::vec![classified(600, 1)]),
        ];
        let map = build_clone_map(&files).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].physical_block, 500);
        assert_eq!(map[0].members, vec![10, 11]);
    }

    #[test]
    fn clone_map_is_empty_without_sharing() {
        let files = [
            (10u64, alloc::vec![classified(500, 1)]),
            (11u64, alloc::vec![classified(600, 1)]),
        ];
        assert_eq!(build_clone_map(&files).unwrap(), [] as [CloneSet; 0]);
    }

    #[test]
    fn clone_map_rejects_a_single_member_group() {
        // A lone file whose extent is shared-flagged (refcnt 2 in the
        // extent-reference tree) but with no peer in the input forms a
        // single-member group. The filter `members.len() > 1` must drop it;
        // a `>= 1` mutant would let it through as a fake clone set.
        let files = [(10u64, alloc::vec![classified(500, 2)])];
        assert_eq!(build_clone_map(&files).unwrap(), [] as [CloneSet; 0]);
    }

    #[test]
    fn a_timeline_without_memory_is_an_error() {
        let records = [
            inode_record(2, 0o040_755, 50),
            drec_record(2, "sub", 20, 4),
            inode_record(20, 0o040_755, 150),
            drec_record(20, "deep.txt", 30, 8),
            inode_record(30, 0o100_644, 200),
        ];
        let image = volume_image(400, catalog_leaf(&records));
        let files = [
            (10, alloc::vec![classified(500, 2)]),
            (11, alloc::vec![classified(500, 2)]),
        ];
        fsmnt_testkit::fail_each_allocation(
            || (catalog_at(&image, 400), Cursor::new(image.clone())),
            |(catalog, mut reader)| {
                build_clone_map(&files)?;
                build_timeline(&mut reader, &catalog, true)
            },
            |error| matches!(error, ApfsError::OutOfMemory),
        );
    }
}
