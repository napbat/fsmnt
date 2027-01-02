//! The tree of an ext volume, compared with a listing of each directory.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use fsmnt_drivers::ExtFilesystem;
use fsmnt_testkit::{CountingReader, Cursor};
use fsmnt_vfs::{FsEntryFlags, FsError, FsTree, TargetFilesystem, TreeEntry};

/// What both ways must tell about a file.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    file_id: Option<u64>,
    is_dir: bool,
    is_link: bool,
    size: u64,
    allocated: Option<u64>,
    modified: Option<DateTime<Utc>>,
}

fn images() -> Vec<PathBuf> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/fs-ext/testdata");
    let mut images: Vec<_> = fs::read_dir(folder)
        .expect("the folder of the images")
        .map(|entry| entry.expect("an image").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "img"))
        .collect();
    images.sort();
    images
}

fn image(name: &str) -> Option<Vec<u8>> {
    let path = images()
        .into_iter()
        .find(|path| path.file_name().is_some_and(|file| file == name))?;
    Some(fs::read(path).expect("read the image"))
}

fn list(filesystem: &mut dyn TargetFilesystem) -> BTreeMap<String, Found> {
    let mut files = BTreeMap::new();
    let mut waiting = vec![String::new()];
    while let Some(directory) = waiting.pop() {
        for entry in filesystem.read_dir(&directory).expect("a listing") {
            let path = format!("{directory}/{}", entry.name);
            if entry.metadata.is_dir {
                waiting.push(path.clone());
            }
            let found = Found {
                file_id: entry.file_id,
                is_dir: entry.metadata.is_dir,
                is_link: entry.flags.contains(FsEntryFlags::REPARSE_POINT),
                size: entry.metadata.size,
                allocated: entry.metadata.allocated,
                modified: entry.metadata.modified,
            };
            files.insert(path, found);
        }
    }
    files
}

/// The files of the tree, without the ones that have no name on the volume.
fn files_of(tree: &FsTree) -> BTreeMap<String, Found> {
    let mut files = BTreeMap::new();
    let Ok(()) = tree.for_each_path(|path, entry| {
        let metadata = entry.metadata();
        if !metadata.flags.contains(FsEntryFlags::SYSTEM_FILE) {
            let found = Found {
                file_id: metadata.file_id,
                is_dir: metadata.is_dir,
                is_link: metadata.flags.contains(FsEntryFlags::REPARSE_POINT),
                size: metadata.size,
                allocated: metadata.allocated,
                modified: metadata.modified,
            };
            assert!(files.insert(format!("/{path}"), found).is_none(), "{path}");
        }
        Ok::<_, Infallible>(())
    });
    files
}

#[test]
fn the_tree_has_the_same_files_as_the_listings() {
    for path in images() {
        let name = path.display();
        let bytes = fs::read(&path).expect("read the image");
        for replay in [true, false] {
            let source = Cursor::new(bytes.clone());
            let opened = if replay {
                ExtFilesystem::new(source)
            } else {
                ExtFilesystem::new_without_replay(source)
            };
            let Ok(mut filesystem) = opened else {
                // Some images are damaged on purpose.
                continue;
            };
            let tree = filesystem.tree().expect("a tree");
            assert_eq!(files_of(&tree), list(&mut filesystem), "{name}");
            assert_eq!(tree.unreadable(), 0, "{name}");
            if replay {
                let orphans: Vec<_> = tree.entries().filter(|entry| entry.is_orphan()).collect();
                assert!(orphans.is_empty(), "{name}: {orphans:?}");
            }
        }
    }
}

#[test]
fn the_tree_has_the_reserved_inodes() {
    let Some(bytes) = image("ext4-quota.img") else {
        return;
    };
    let mut filesystem = ExtFilesystem::new(Cursor::new(bytes)).expect("open");
    let tree = filesystem.tree().expect("a tree");
    for name in ["<journal 8>", "<user quota 3>", "<group quota 4>"] {
        let entry = tree.find(name).unwrap_or_else(|| panic!("no {name}"));
        let metadata = entry.metadata();
        assert!(metadata.flags.contains(FsEntryFlags::SYSTEM_FILE), "{name}");
        assert!(metadata.allocated > Some(0), "{name}");
    }
}

#[test]
fn only_the_first_name_of_a_file_is_not_a_hard_link() {
    for path in images() {
        let Ok(source) = fs::read(&path).map(Cursor::new) else {
            continue;
        };
        let Ok(mut filesystem) = ExtFilesystem::new(source) else {
            continue;
        };
        let tree = filesystem.tree().expect("a tree");
        let mut first_names = BTreeMap::new();
        for entry in tree.entries().map(TreeEntry::metadata) {
            if !entry.is_dir {
                let count: &mut u32 = first_names.entry(entry.file_id).or_default();
                *count += u32::from(!entry.flags.contains(FsEntryFlags::HARD_LINK));
            }
        }
        assert!(first_names.values().all(|count| *count == 1), "{path:?}");
    }
}

#[test]
fn a_file_without_a_name_is_an_orphan_or_in_the_salvage_directory() {
    let Some(mut bytes) = image("ext4.img") else {
        return;
    };
    // The entry gets the inode 0, which means that it is deleted. The checksum
    // of the block becomes wrong, so the directory also counts as damaged.
    let name = b"nested.txt";
    let places: Vec<_> = (0..bytes.len() - name.len())
        .filter(|start| bytes[*start..].starts_with(name) && bytes[start - 2] == 10)
        .collect();
    let mut number = [0; 4];
    for place in &places {
        number.copy_from_slice(&bytes[place - 8..place - 4]);
        bytes[place - 8..place - 4].fill(0);
    }
    let number = u32::from_le_bytes(number);
    let orphan = format!("inode-{number}");

    let tree = ExtFilesystem::new(Cursor::new(bytes.clone()))
        .and_then(|mut filesystem| filesystem.tree())
        .expect("a tree");
    assert!(tree.find("subdir/nested.txt").is_none());
    assert_eq!(tree.unreadable(), 1);
    let found = tree
        .entries()
        .find(|entry| entry.is_orphan() && entry.name() == orphan)
        .expect("the file");
    assert_eq!(found.metadata().size, 12);

    let mut salvage = ExtFilesystem::new_salvaging(Cursor::new(bytes), true).expect("open");
    let tree = salvage.tree().expect("a tree");
    let path = format!(".fsmnt-salvage/{orphan}");
    assert!(tree.find(&path).is_some(), "{path}");
    assert_eq!(salvage.read(&path).expect("read"), b"Nested file\n");
}

#[test]
fn the_progress_grows_to_the_total_and_can_cancel() {
    let Some(bytes) = image("ext4.img") else {
        return;
    };
    let mut filesystem = ExtFilesystem::new(Cursor::new(bytes)).expect("open");
    let mut reports = Vec::new();
    filesystem
        .tree_with_progress(&mut |done: u64, total: u64| {
            reports.push((done, total));
            true
        })
        .expect("a tree");
    assert!(reports.is_sorted(), "{reports:?}");
    let (done, total) = *reports.last().expect("a report");
    assert_eq!(done, total);

    for stop in [0, reports.len() / 2, reports.len() - 1] {
        let mut left = stop;
        let result = filesystem.tree_with_progress(&mut |_: u64, _: u64| {
            let goes_on = left > 0;
            left = left.saturating_sub(1);
            goes_on
        });
        assert!(matches!(result, Err(FsError::Cancelled)), "{result:?}");
    }
}

#[test]
fn the_tree_takes_few_reads() {
    let Some(bytes) = image("ext4.img") else {
        return;
    };
    let mut source = CountingReader::new(Cursor::new(bytes));
    let mut filesystem = ExtFilesystem::new(&mut source).expect("open");
    let tree = filesystem.tree().expect("a tree");
    assert!(tree.len() > 500);
    drop(filesystem);
    let reads = source.stats().read_calls();
    assert!(reads < 60, "{reads} reads for {} files", tree.len());
}

#[test]
fn a_symbolic_link_tells_its_target_and_is_no_file() {
    let Some(image) = image("ext4.img") else {
        return;
    };
    let mut filesystem = ExtFilesystem::new(Cursor::new(image)).expect("open the image");
    for name in ["short_link", "long_link"] {
        let metadata = filesystem.metadata(name).expect("metadata");
        assert!(metadata.is_symlink && !metadata.is_dir, "{name}");
        let target = filesystem.read_link(name).expect("target");
        assert_eq!(
            u64::try_from(target.len()).ok(),
            Some(metadata.size),
            "{name}"
        );
    }
    assert!(matches!(
        filesystem.read_link("lost+found"),
        Err(FsError::InvalidPath(_))
    ));
}
