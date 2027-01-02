//! Recovery checks against a fixture with multiple committed root generations.

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use fs_btrfs::io::ReadAt;
use fs_btrfs::{Btrfs, BtrfsSuperblock};
use fsmnt_testkit::fixture_path;

use crate::image_file::{Corrupting, ImageFile};

const FIXTURE: &str = "testdata/btrfs-root-recovery.img";
const STABLE_CONTENTS: &[u8] = b"survives historical root recovery\n";

/// Opens an image and damages the tree blocks at the logical addresses.
fn corrupt_trees<'c>(
    path: &Path,
    superblock: &BtrfsSuperblock,
    logicals: Vec<u64>,
    corruptions: &'c AtomicU32,
) -> impl ReadAt + use<'c> {
    let tree_uuid = *superblock.tree_uuid();
    Corrupting::open(path, corruptions, move |_, data: &mut [u8]| {
        let is_target = data.len() > 101
            && data.get(32..48) == Some(tree_uuid.as_slice())
            && logicals
                .iter()
                .any(|logical| data.get(48..56) == Some(&logical.to_le_bytes()));
        if is_target {
            data[101] ^= 1;
        }
        is_target
    })
}

fn read_stable(volume: &Btrfs<impl ReadAt>) -> Vec<u8> {
    let entry = volume
        .resolve_path([b"stable.txt".as_slice()])
        .expect("stable recovery file");
    volume.read_file(entry).expect("read stable recovery file")
}

#[test]
fn corrupt_live_root_recovers_through_historical_root() {
    let path = fixture_path(env!("CARGO_MANIFEST_DIR"), FIXTURE);
    if !path.exists() {
        return;
    }
    let baseline = Btrfs::new(ImageFile::open(&path).expect("recovery fixture"))
        .expect("open recovery fixture");
    let live_generation = baseline.superblock().generation();
    let live_root = baseline.superblock().root();
    assert_eq!(baseline.superblock().root_backups().len(), 4);
    assert!(baseline.superblock().root_backups().iter().any(|backup| {
        backup.root_tree().generation() < live_generation
            && backup.root_tree().logical() != live_root
    }));

    let corruptions = AtomicU32::new(0);
    let reader = corrupt_trees(&path, baseline.superblock(), vec![live_root], &corruptions);
    let recovered = Btrfs::new(reader).expect("open corrupt-root fixture");

    let recovery = recovered.recovery().expect("historical recovery metadata");
    assert!(recovery.generation() < live_generation);
    assert!(!recovery.used_backup_chunk_tree());
    assert_eq!(recovered.active_generation(), recovery.generation());
    assert!(
        corruptions.load(Ordering::Relaxed) >= 2,
        "both live-root metadata replicas must be rejected"
    );
    assert_eq!(read_stable(&recovered), STABLE_CONTENTS);
}

#[test]
fn corrupt_live_and_historical_roots_fail_closed() {
    let path = fixture_path(env!("CARGO_MANIFEST_DIR"), FIXTURE);
    if !path.exists() {
        return;
    }
    let baseline = Btrfs::new(ImageFile::open(&path).expect("recovery fixture"))
        .expect("open recovery fixture");
    let mut roots = vec![baseline.superblock().root()];
    roots.extend(
        baseline
            .superblock()
            .root_backups()
            .iter()
            .map(|backup| backup.root_tree().logical()),
    );
    roots.sort_unstable();
    roots.dedup();

    let corruptions = AtomicU32::new(0);
    let reader = corrupt_trees(&path, baseline.superblock(), roots, &corruptions);
    let error = Btrfs::new(reader).expect_err("all candidate roots must be rejected");

    assert!(
        matches!(
            error,
            fs_btrfs::BtrfsError::InvalidChecksum {
                structure: "tree block",
                ..
            }
        ),
        "the live-root checksum error must remain authoritative: {error:?}"
    );
    assert!(
        corruptions.load(Ordering::Relaxed) >= 2,
        "both live-root metadata replicas must be rejected"
    );
}

#[test]
fn corrupt_live_chunk_root_recovers_with_historical_chunk_tree() {
    let path = fixture_path(env!("CARGO_MANIFEST_DIR"), FIXTURE);
    if !path.exists() {
        return;
    }
    let baseline = Btrfs::new(ImageFile::open(&path).expect("recovery fixture"))
        .expect("open recovery fixture");
    let live_generation = baseline.superblock().generation();
    let live_chunk_root = baseline.superblock().chunk_root();
    assert!(baseline.superblock().root_backups().iter().any(|backup| {
        backup.chunk_tree().logical() != live_chunk_root
            && backup.root_tree().generation() < live_generation
    }));

    let corruptions = AtomicU32::new(0);
    let reader = corrupt_trees(
        &path,
        baseline.superblock(),
        vec![live_chunk_root],
        &corruptions,
    );
    let recovered = Btrfs::new(reader).expect("open corrupt-chunk fixture");

    let recovery = recovered.recovery().expect("historical recovery metadata");
    assert!(recovery.generation() < live_generation);
    assert!(recovery.used_backup_chunk_tree());
    assert_eq!(recovered.active_generation(), recovery.generation());
    assert!(
        corruptions.load(Ordering::Relaxed) >= 2,
        "both live chunk-root replicas must be rejected"
    );
    assert_eq!(read_stable(&recovered), STABLE_CONTENTS);
}
