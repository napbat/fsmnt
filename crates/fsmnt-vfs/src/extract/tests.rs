use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use nostdio::NoProgress;

use super::{ExtractError, ExtractReport, extract, recover};
use crate::{
    DeletedContent, DeletedEvidence, DeletedFile, DirFilesystem, FsEntry, FsEntryFlags, FsError,
    FsMetadata, FsResult, OpenedFile, OpenedTarget, TargetFilesystem,
};

/// A filesystem of a hostile image. A directory lists its names as they are.
struct Image {
    directories: BTreeMap<&'static str, Vec<(&'static str, bool)>>,
}

/// The name of a symbolic link, and the name of a device.
const LINK: &str = "link";
const DEVICE: &str = "device";

const CONTENT: &[u8] = b"content";

impl TargetFilesystem for Image {
    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        if path == DEVICE {
            return Err(FsError::NotAFile(path.to_owned()));
        }
        let metadata = self.metadata(path)?;
        Ok(OpenedTarget::file(path, metadata, ())?)
    }

    fn read_link(&self, _path: &str) -> FsResult<Vec<u8>> {
        Ok(b"/etc/passwd".to_vec())
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Ok([CONTENT, path.as_bytes()].concat())
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        if path.ends_with("damaged") && offset > 0 {
            return Err(FsError::damaged("bad block"));
        }
        let data = self.read(path)?;
        let rest = &data[usize::try_from(offset).expect("offset").min(data.len())..];
        buffer[..rest.len()].copy_from_slice(rest);
        Ok(rest.len())
    }

    fn try_exists(&self, _path: &str) -> FsResult<bool> {
        Ok(true)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        Ok(self.directories.contains_key(path))
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        Ok(!self.directories.contains_key(path))
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        Ok(FsMetadata {
            is_dir: self.directories.contains_key(path),
            // No host has this time.
            modified: Some(DateTime::<Utc>::MAX_UTC),
            ..FsMetadata::default()
        })
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        let names = self
            .directories
            .get(path)
            .ok_or_else(|| FsError::NotADirectory(path.to_owned()))?
            .clone();
        Ok(names
            .into_iter()
            .map(|(name, is_dir)| FsEntry {
                name: name.to_owned(),
                flags: FsEntryFlags::empty(),
                file_id: None,
                metadata: FsMetadata {
                    is_dir,
                    is_symlink: name == LINK,
                    modified: Some(DateTime::<Utc>::MAX_UTC),
                    ..FsMetadata::default()
                },
            })
            .collect())
    }
}

fn run(filesystem: &dyn TargetFilesystem, paths: &[&str], target: &Path) -> ExtractReport {
    extract(filesystem, paths, target, &mut NoProgress).expect("extract")
}

#[test]
fn files_keep_their_place_content_and_time() {
    let source = tempfile::tempdir().expect("source");
    let root = source.path();
    fs::create_dir_all(root.join("docs/deep")).expect("directories");
    fs::write(root.join("docs/deep/a.txt"), "a").expect("file");
    fs::write(root.join("docs/large"), vec![7; super::BLOCK + 1]).expect("file");
    fs::write(root.join("other"), "other").expect("file");
    let target = tempfile::tempdir().expect("target");

    let filesystem = DirFilesystem::new(root);
    let all = target.path().join("new/all");
    let report = run(&filesystem, &[], &all);
    assert_eq!((report.files, report.directories), (3, 2));
    assert_eq!(report.bytes, 1024 * 1024 + 1 + 1 + 5);
    assert_eq!(fs::read(all.join("docs/deep/a.txt")).expect("copy"), b"a");
    assert!(fs::read(all.join("docs/large")).expect("copy") == vec![7; super::BLOCK + 1]);
    let modified = |path: &Path| {
        let metadata = fs::metadata(path).expect("metadata");
        metadata.modified().expect("time of the change")
    };
    assert_eq!(modified(&all.join("other")), modified(&root.join("other")));

    let some = target.path().join("some");
    let report = run(&filesystem, &["/docs/deep/", "other", "missing"], &some);
    assert_eq!(fs::read(some.join("deep/a.txt")).expect("copy"), b"a");
    assert_eq!(fs::read(some.join("other")).expect("copy"), b"other");
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].path, "missing");
}

#[test]
fn a_hostile_name_stays_in_the_target() {
    let outside = tempfile::tempdir().expect("directory");
    let target = outside.path().join("target");
    let image = Image {
        directories: BTreeMap::from([
            (
                "",
                vec![
                    ("../escaped", false),
                    ("..", true),
                    ("/absolute", false),
                    ("same", false),
                    ("same", false),
                ],
            ),
            ("..", vec![("inner", false)]),
        ]),
    };
    let report = run(&image, &[], &target);

    assert_eq!(report.failures.len(), 0, "{:?}", report.failures);
    assert_eq!(names(outside.path()), ["target"]);
    assert_eq!(
        names(&target),
        ["%2E%2E", "%2Fabsolute", "..%2Fescaped", "same", "same (2)"]
    );
    assert_eq!(names(&target.join("%2E%2E")), ["inner"]);
    let renamed: Vec<_> = report
        .renamed
        .iter()
        .map(|entry| (entry.path.as_str(), entry.name.as_str()))
        .collect();
    assert_eq!(
        renamed,
        [
            ("../escaped", "..%2Fescaped"),
            ("..", "%2E%2E"),
            ("/absolute", "%2Fabsolute"),
            ("same", "same (2)"),
        ]
    );
}

#[test]
fn damage_links_and_devices_cost_only_their_entry() {
    let target = tempfile::tempdir().expect("target");
    let image = Image {
        directories: BTreeMap::from([(
            "",
            vec![
                ("damaged", false),
                ("lost", true),
                (LINK, false),
                (DEVICE, false),
                ("good", false),
            ],
        )]),
    };
    let report = run(&image, &[], target.path());

    let failed: Vec<_> = report
        .failures
        .iter()
        .map(|failure| failure.path.as_str())
        .collect();
    assert_eq!(failed, ["damaged", "lost"]);
    let read = |name| fs::read(target.path().join(name)).expect("copy");
    assert_eq!(
        read("damaged"),
        b"contentdamaged",
        "the bytes before the damage"
    );
    assert_eq!(read("good"), b"contentgood");
    assert_eq!(report.links.len(), 1);
    assert_eq!(report.links[0].path, LINK);
    assert_eq!(report.links[0].target.as_deref(), Some("/etc/passwd"));
    assert_eq!(report.special, [DEVICE]);
    assert_eq!(names(target.path()), ["damaged", "good", "lost"]);
}

#[test]
fn a_directory_with_content_is_left_alone() {
    let target = tempfile::tempdir().expect("target");
    fs::write(target.path().join("mine"), "mine").expect("file");
    let image = Image {
        directories: BTreeMap::from([("", vec![("mine", false)])]),
    };
    let result = extract(&image, &[], target.path(), &mut NoProgress);
    assert!(
        matches!(result, Err(ExtractError::NotEmpty(_))),
        "{result:?}"
    );
    assert_eq!(fs::read(target.path().join("mine")).expect("file"), b"mine");
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(directory)
        .expect("directory")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    names.sort();
    names
}

#[test]
fn deleted_files_get_their_old_place_and_stay_in_the_target() {
    struct Trash;
    impl TargetFilesystem for Trash {
        fn open_deleted(&self, file: &DeletedFile) -> FsResult<OpenedFile> {
            if file.id == 0 {
                return Err(FsError::NotFound(file.path.clone()));
            }
            Ok(OpenedFile::new(file.path.as_str(), file.metadata(), ())?)
        }
        fn read(&self, path: &str) -> FsResult<Vec<u8>> {
            Ok(path.as_bytes().to_vec())
        }
        fn try_exists(&self, _path: &str) -> FsResult<bool> {
            Ok(false)
        }
        fn try_is_dir(&self, _path: &str) -> FsResult<bool> {
            Ok(false)
        }
        fn try_is_file(&self, _path: &str) -> FsResult<bool> {
            Ok(false)
        }
        fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
            Err(FsError::NotFound(path.to_owned()))
        }
        fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
            Err(FsError::NotFound(path.to_owned()))
        }
    }

    let files: Vec<_> = ["gone", "a/b/file", "a/b/file", "a/other", "../../up", "a"]
        .iter()
        .zip(0..)
        .map(|(path, id)| DeletedFile {
            id,
            path: (*path).to_owned(),
            is_orphan: false,
            is_dir: false,
            size: 0,
            modified: None,
            content: DeletedContent::Free,
            evidence: DeletedEvidence::Last,
        })
        .collect();
    let outside = tempfile::tempdir().expect("directory");
    let target = outside.path().join("target");
    let report = recover(&Trash, &files, &target, &mut NoProgress).expect("recover");

    assert_eq!((report.files, report.failures.len()), (5, 1));
    assert_eq!(names(outside.path()), ["target"]);
    assert_eq!(names(&target), ["%2E%2E", "a", "a (2)"]);
    assert_eq!(names(&target.join("a/b")), ["file", "file (2)"]);
    assert_eq!(
        fs::read(target.join("%2E%2E/%2E%2E/up")).expect("copy"),
        b"../../up"
    );
}

/// Each of its two directories has both of them.
struct Loop;

impl TargetFilesystem for Loop {
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        Err(FsError::NotAFile(path.to_owned()))
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotAFile(path.to_owned()))
    }

    fn try_exists(&self, _path: &str) -> FsResult<bool> {
        Ok(true)
    }

    fn try_is_dir(&self, _path: &str) -> FsResult<bool> {
        Ok(true)
    }

    fn try_is_file(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn metadata(&self, _path: &str) -> FsResult<FsMetadata> {
        Ok(FsMetadata {
            is_dir: true,
            ..FsMetadata::default()
        })
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        let entry = |(name, id): (&str, u64)| {
            Ok(FsEntry {
                name: name.to_owned(),
                flags: FsEntryFlags::empty(),
                file_id: Some(id),
                metadata: self.metadata(path)?,
            })
        };
        [("a", 1), ("b", 2)].into_iter().map(entry).collect()
    }
}

#[test]
fn directories_that_hold_each_other_have_an_end() {
    let tree = Loop.tree().expect("tree");
    // The root has two, and each of them has two entries that lead nowhere new.
    assert_eq!((tree.len(), tree.unreadable()), (6, 4));

    let target = tempfile::tempdir().expect("target");
    let report = run(&Loop, &[], target.path());
    assert_eq!((report.directories, report.failures.len()), (2, 4));
}
