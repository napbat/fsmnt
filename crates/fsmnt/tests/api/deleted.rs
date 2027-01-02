//! Deleted files and links of an NTFS volume. `testdata/ntfs/generate.sh` tells
//! what is on it.

use std::collections::BTreeMap;
use std::io::{Cursor, Read as _};
use std::path::Path;

use flate2::read::GzDecoder;
use fsmnt::{DeletedContent, DeletedFile, FsError, NoProgress, Volume, drivers};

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
    let mut volume = volume();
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
