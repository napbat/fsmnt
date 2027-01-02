//! Listings of large and of damaged directories.

use std::collections::BTreeMap;
use std::fs;

use fsmnt_vfs::{
    DirFilesystem, FileRef, FsDetails, FsEntry, FsError, FsMetadata, FsResult, MountAccess,
    OpenedTarget, TargetFilesystem,
};

use crate::support::{on_writable_volumes, with_mount};

/// More than one answer of FUSE can hold. Dokany asks for the whole directory at once, and
/// needs some milliseconds to create a file.
const FILES: usize = if cfg!(windows) { 300 } else { 3_000 };

/// `rm -r` removes the entries while it reads them. No name can be lost or come two times.
#[test]
fn each_entry_of_a_large_directory_comes_one_time() {
    on_writable_volumes(
        |root| {
            let directory = root.join("large");
            fs::create_dir(&directory).expect("create a directory");
            for file in 0..FILES {
                fs::write(directory.join(format!("a rather long name {file}")), b"")
                    .expect("write a file");
            }
            let mut names = BTreeMap::new();
            for entry in fs::read_dir(&directory).expect("open the directory") {
                let entry = entry.expect("read the directory");
                assert_eq!(entry.metadata().expect("stat").len(), 0);
                fs::remove_file(entry.path()).expect("remove a file");
                *names.entry(entry.file_name()).or_insert(0) += 1;
            }
            assert_eq!(names.len(), FILES);
            assert!(names.values().all(|count| *count == 1));
            fs::remove_dir(&directory).expect("the directory is empty");
        },
        |(), source| assert!(!source.exists("large")),
    );
}

/// A directory with one file that cannot be read.
struct Damaged(DirFilesystem);

impl Damaged {
    fn check(path: &str) -> FsResult<&str> {
        if path == "damaged" {
            return Err(FsError::damaged("the file is damaged"));
        }
        Ok(path)
    }
}

impl TargetFilesystem for Damaged {
    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        self.0.open(Self::check(path)?)
    }

    fn details(&self, file: FileRef<'_>, want: fsmnt_vfs::DetailMask) -> FsResult<FsDetails> {
        Self::check(file.path())?;
        self.0.details(file, want)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        self.0.read(Self::check(path)?)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.0.try_exists(path)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.0.try_is_dir(path)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.0.try_is_file(path)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.0.metadata(Self::check(path)?)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.0.read_dir(path)
    }
}

#[test]
fn a_damaged_file_does_not_hide_the_others() {
    let directory = tempfile::tempdir().expect("temporary directory");
    for name in ["before", "damaged", "other"] {
        fs::write(directory.path().join(name), b"data").expect("write a file");
    }
    let fs = Damaged(DirFilesystem::new(directory.path()));
    with_mount(Box::new(fs), MountAccess::ReadOnly, |root| {
        let mut names: Vec<_> = fs::read_dir(root)
            .expect("open the directory")
            .map(|entry| entry.expect("read the directory").file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["before", "damaged", "other"]);
        fs::read(root.join("damaged")).expect_err("the file is damaged");
        assert_eq!(fs::read(root.join("other")).expect("read"), b"data");
    });
}
