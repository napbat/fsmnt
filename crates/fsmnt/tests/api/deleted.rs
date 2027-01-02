//! Deleted files, and links of an NTFS volume. `testdata/ntfs/generate.sh` tells
//! what is on it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{Cursor, Read as _};
use std::path::Path;

use flate2::read::GzDecoder;
use fsmnt::{DeletedContent, DeletedEvidence, DeletedFile, FsError, NoProgress, Volume, drivers};
use sha2::{Digest as _, Sha256};

fn volume() -> Volume {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ntfs/deleted.img.gz");
    let packed = std::fs::read(path).expect("fixture");
    let mut image = Vec::new();
    GzDecoder::new(packed.as_slice())
        .read_to_end(&mut image)
        .expect("unpack");
    Volume::from_reader(Cursor::new(image), &drivers::default_registry()).expect("open the volume")
}

fn deleted(volume: &mut Volume) -> BTreeMap<String, DeletedFile> {
    volume
        .deleted_files(&mut NoProgress)
        .expect("deleted files")
        .into_iter()
        .map(|file| (file.path.clone(), file))
        .collect()
}

#[test]
fn a_deleted_file_has_its_path_and_the_state_of_its_space() {
    let files = deleted(&mut volume());
    let found: Vec<_> = files
        .values()
        .map(|file| (file.path.as_str(), file.size, file.is_orphan, file.content))
        .collect();
    assert_eq!(
        found,
        [
            ("docs/old/free.txt", 15_000, false, DeletedContent::Free),
            (
                "docs/old/reused.txt",
                140_000,
                false,
                DeletedContent::Reused
            ),
            ("docs/old/small.txt", 6, false, DeletedContent::Free),
            ("orphan.txt", 7, true, DeletedContent::Free),
        ]
    );
}

#[test]
fn the_content_of_deleted_files_comes_back() {
    let mut volume = volume();
    let files = deleted(&mut volume);
    let directory = tempfile::tempdir().expect("temp dir");
    let target = directory.path().join("copy");
    let free = files
        .values()
        .filter(|file| file.content == DeletedContent::Free);
    let mut filesystem = volume.into_filesystem();
    let report =
        fsmnt::recover(filesystem.as_mut(), free, &target, &mut NoProgress).expect("recover");
    assert!(report.failures.is_empty(), "{:?}", report.failures);

    let read = |path: &str| std::fs::read_to_string(target.join(path)).expect("copy");
    assert_eq!(read("docs/old/free.txt"), "free\n".repeat(3000));
    assert_eq!(read("docs/old/small.txt"), "small\n");
    assert_eq!(read("orphan.txt"), "orphan\n");
}

#[test]
fn a_record_with_a_new_owner_is_not_the_deleted_file() {
    let mut volume = volume();
    let mut file = deleted(&mut volume).remove("orphan.txt").expect("file");
    // The number of an older owner of the record.
    file.id -= 1 << 48;
    assert!(matches!(
        volume.open_deleted(&file),
        Err(FsError::NotFound(_))
    ));
}

#[test]
fn a_link_tells_where_it_leads() {
    let volume = volume();
    assert!(volume.metadata("link").expect("metadata").is_symlink);
    assert_eq!(volume.read_link("link").expect("link"), b"../docs/kept.txt");
    let entries = volume.read_dir("").expect("listing");
    let links: Vec<_> = entries
        .iter()
        .filter(|entry| entry.metadata.is_symlink)
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(links, ["link"]);
    assert!(matches!(
        volume.read_link("docs"),
        Err(FsError::InvalidPath(_))
    ));
}

/// Linux made these volumes, with a list of what it deleted. `gen-deleted.sh` of each
/// format tells how.
#[test]
fn what_the_drivers_of_linux_deleted_comes_back() {
    let formats = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats");
    for (format, name, all) in [
        ("fs-ext", "ext2", 83),
        ("fs-ext", "ext4", 87),
        ("fs-fat", "fat12", 100),
        ("fs-fat", "fat32", 100),
        ("fs-exfat", "exfat", 101),
    ] {
        let image = format!("testdata/deleted-{name}.img.zst");
        let image = fsmnt_testkit::read_zstd_fixture(formats.join(format), image);
        let image = Cursor::new(image.expect("fixture"));
        let volume =
            Volume::from_reader(image, &drivers::default_registry()).expect("open the volume");
        let list = formats.join(format!("{format}/testdata/deleted-{name}.tsv"));
        let list = std::fs::read_to_string(list).expect("list");
        let known: BTreeSet<_> = list
            .lines()
            .filter(|line| !line.starts_with("live"))
            .filter_map(|line| line.rsplit('\t').next())
            .collect();

        let files = volume
            .deleted_files(&mut NoProgress)
            .expect("deleted files");
        let free: Vec<_> = files
            .iter()
            .filter(|file| file.content == DeletedContent::Free && !file.is_dir)
            .collect();
        let directory = tempfile::tempdir().expect("temp dir");
        let target = directory.path().join("copy");
        let filesystem = volume.into_filesystem();
        let copies = free.iter().copied();
        let report = fsmnt::recover(filesystem.as_ref(), copies, &target, &mut NoProgress);
        let report = report.expect("recover");
        assert!(report.failures.is_empty(), "{name}: {:?}", report.failures);

        // The path alone is not enough, because some files lost a part of it.
        let mut right = BTreeSet::new();
        for file in free {
            let copy = std::fs::read(target.join(&file.path)).expect("copy");
            let digest = Sha256::digest(&copy);
            let digest = digest.iter().fold(String::new(), |mut text, byte| {
                write!(text, "{byte:02x}").expect("a text");
                text
            });
            let is_right = known.contains(digest.as_str());
            let path = &file.path;
            assert!(
                is_right || file.evidence != DeletedEvidence::Last,
                "{name}: {path}"
            );
            right.extend(is_right.then_some(digest));
        }
        assert_eq!(right.len(), all, "{name}");
    }
}
