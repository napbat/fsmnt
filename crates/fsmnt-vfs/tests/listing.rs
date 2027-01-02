//! Listings from a position, with and without changes in between.
#![cfg(feature = "std")]

use std::fs;
use std::ops::ControlFlow;

use fsmnt_testkit::{check_changing_listing, check_listing};
use fsmnt_vfs::{
    DirFilesystem, FileKind, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, ListDetail,
    ListOutcome, ListPosition, MountNamespace, OpenedDirectory, OpenedFile, OpenedTarget,
    TargetFilesystem,
};
use tempfile::TempDir;

/// More files than one part of a listing holds.
const FILES: usize = 1500;

fn directory(files: usize) -> TempDir {
    let directory = tempfile::tempdir().expect("temporary directory");
    for number in 0..files {
        fs::write(directory.path().join(format!("file {number}")), b"").expect("file");
    }
    directory
}

#[test]
fn a_host_directory_is_listed_in_parts() {
    let directory = directory(FILES);
    fs::create_dir(directory.path().join("sub")).expect("directory");
    let filesystem = DirFilesystem::new(directory.path());
    check_listing(&filesystem, "");
    check_listing(&filesystem, "sub");
}

#[test]
fn a_host_directory_changes_during_a_listing() {
    for batch in [1, 100, 700] {
        let directory = directory(FILES);
        let path = |name: &str| directory.path().join(name);
        let filesystem = DirFilesystem::new(directory.path());
        let mut round = 0;
        check_changing_listing(&filesystem, "", batch, &mut |taken| {
            // Most files stay, and the listing must come to an end.
            if round == FILES / 5 {
                return;
            }
            // The entry with the position goes, one that is perhaps not listed yet too,
            // and a new one comes.
            // Each of both can be gone already.
            let _ = fs::remove_file(path(taken.last().expect("an entry")));
            let _ = fs::remove_file(path(&format!("file {}", FILES - 1 - round)));
            fs::write(path(&format!("new {round}")), b"").expect("new file");
            round += 1;
        });
        assert!(round > 0);
    }
}

#[test]
fn a_namespace_lists_its_mounts_one_time() {
    let root = directory(300);
    for name in ["home", "mnt/first", "mnt/second"] {
        fs::create_dir_all(root.path().join(name)).expect("mount point");
    }
    let home = directory(3);
    let mut namespace = MountNamespace::new(Box::new(DirFilesystem::new(root.path())));
    for mount_point in ["/home", "/mnt/first", "/mnt/second"] {
        let filesystem = Box::new(DirFilesystem::new(home.path()));
        namespace.attach(mount_point, filesystem).expect("attach");
    }
    for path in ["", "home", "mnt", "mnt/first"] {
        check_listing(&namespace, path);
    }
    // Now only the mounts know this directory.
    fs::remove_dir_all(root.path().join("mnt")).expect("remove the mount points");
    for path in ["", "mnt"] {
        check_listing(&namespace, path);
    }
    let mut round = 0;
    check_changing_listing(&namespace, "", 10, &mut |_| {
        fs::write(root.path().join(format!("new {round}")), b"").expect("new file");
        round += 1;
    });
}

/// A filesystem with the default listing, as FAT or NTFS gives short names.
struct ShortNames;

impl TargetFilesystem for ShortNames {
    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        Ok(OpenedTarget::directory(path, self.metadata(path)?, ())?)
    }

    fn read_open_file(&self, file: &OpenedFile, _: u64, _: &mut [u8]) -> FsResult<usize> {
        Err(FsError::NotAFile(file.path().to_owned()))
    }

    fn load_open_directory(&self, _directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let entry = |name: &str, flags, file_id| FsEntry {
            name: name.to_owned(),
            flags,
            file_id: Some(file_id),
            metadata: FsMetadata::default(),
        };
        Ok(vec![
            entry("LONGNA~1", FsEntryFlags::SHORT_NAME, 1),
            entry("long name", FsEntryFlags::empty(), 1),
            entry("ALONE", FsEntryFlags::SHORT_NAME, 2),
            entry("$MFT", FsEntryFlags::SYSTEM_FILE, 3),
        ])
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
        let directory = self.open(path)?.into_directory()?;
        self.load_open_directory(&directory)
    }
}

#[test]
fn the_default_listing_knows_which_names_to_hide() {
    check_listing(&ShortNames, "");
    let directory = ShortNames
        .open("")
        .and_then(OpenedTarget::into_directory)
        .expect("open");
    let mut visible = Vec::new();
    let mut list = |from| {
        ShortNames.list_open_directory(&directory, from, ListDetail::Names, &mut |entry| {
            if entry.is_visible() {
                visible.push(entry.name.to_owned());
            }
            ControlFlow::Continue(())
        })
    };
    assert_eq!(list(ListPosition::START).expect("list"), ListOutcome::End);
    // A program of the system can send any number.
    for raw in [99, i64::MAX.cast_unsigned(), u64::MAX] {
        let outcome = list(ListPosition::from_raw(raw)).expect("no entries");
        assert_eq!(outcome, ListOutcome::End);
    }
    assert_eq!(visible, ["long name", "ALONE"]);
}

#[test]
fn a_listing_tells_the_type() {
    let directory = directory(1);
    fs::create_dir(directory.path().join("sub")).expect("directory");
    let filesystem = DirFilesystem::new(directory.path());
    let opened = filesystem
        .open("")
        .and_then(OpenedTarget::into_directory)
        .expect("open");
    let mut kinds = Vec::new();
    let outcome = filesystem
        .list_open_directory(
            &opened,
            ListPosition::START,
            ListDetail::Names,
            &mut |entry| {
                kinds.push((entry.name.to_owned(), entry.kind));
                ControlFlow::Continue(())
            },
        )
        .expect("list");
    assert_eq!(outcome, ListOutcome::End);
    kinds.sort_by(|first, second| first.0.cmp(&second.0));
    assert_eq!(
        kinds,
        [
            ("file 0".to_owned(), Some(FileKind::File)),
            ("sub".to_owned(), Some(FileKind::Directory)),
        ]
    );
}
