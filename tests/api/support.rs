//! Media and filesystems that several test modules share.

use std::path::{Path, PathBuf};

use fsmnt::{FsEntry, FsError, FsMetadata, FsResult, TargetFilesystem};

/// A filesystem without a file, for a test that checks only how it was opened.
pub(crate) struct EmptyFilesystem;

impl TargetFilesystem for EmptyFilesystem {
    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotFound(path.to_string()))
    }

    fn try_exists(&mut self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn try_is_dir(&mut self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn try_is_file(&mut self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        Err(FsError::NotFound(path.to_string()))
    }

    fn read_dir(&mut self, _path: &str) -> FsResult<Vec<FsEntry>> {
        Ok(Vec::new())
    }
}

/// Write `media` as a raw image and return its path, with the directory that
/// keeps it alive.
pub(crate) fn image_file(media: &[u8]) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().expect("temporary image directory");
    let path = directory.path().join("disk.bin");
    std::fs::write(&path, media).expect("write raw image");
    (directory, path)
}

/// Read a generated ext image, or return `None` when it is absent.
pub(crate) fn ext_fixture(name: &str) -> Option<Vec<u8>> {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/formats/fs-ext/testdata");
    std::fs::read(testdata.join(name)).ok()
}
