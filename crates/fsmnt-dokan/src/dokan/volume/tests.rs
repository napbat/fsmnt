//! Unit tests for the reads of a volume.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_core::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, MountConfig, OpenedTarget,
    TargetFilesystem, filter_entries,
};

use super::DokanFs;

#[derive(Default)]
struct CallCounts {
    metadata: AtomicUsize,
    read_dir: AtomicUsize,
}

struct CountingFilesystem {
    calls: Arc<CallCounts>,
}

impl TargetFilesystem for CountingFilesystem {
    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotAFile(path.to_string()))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        Ok(matches!(path, "file.txt" | "folder"))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        Ok(path == "folder")
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        Ok(path == "file.txt")
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        self.calls.metadata.fetch_add(1, Ordering::Relaxed);
        match path {
            "file.txt" => Ok(FsMetadata {
                size: 12,
                ..FsMetadata::default()
            }),
            "folder/visible.txt" => Ok(FsMetadata {
                size: 7,
                ..FsMetadata::default()
            }),
            "" | "folder" => Ok(FsMetadata {
                is_dir: true,
                ..FsMetadata::default()
            }),
            _ => Err(FsError::NotFound(path.to_string())),
        }
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.calls.read_dir.fetch_add(1, Ordering::Relaxed);
        if path != "folder" {
            return Err(FsError::NotADirectory(path.to_string()));
        }
        Ok(vec![
            entry("visible.txt", FsEntryFlags::empty(), Some(1), 7),
            entry("LongFileName.txt", FsEntryFlags::empty(), Some(2), 9),
            entry("LONGFI~1.TXT", FsEntryFlags::SHORT_NAME, Some(2), 9),
            entry("$MFT", FsEntryFlags::SYSTEM_FILE, Some(3), 1),
        ])
    }

    fn total_size(&self) -> Option<u64> {
        Some(1_024)
    }

    fn free_space(&mut self) -> Option<u64> {
        Some(512)
    }
}

fn entry(name: &str, flags: FsEntryFlags, file_id: Option<u64>, size: u64) -> FsEntry {
    FsEntry {
        name: name.to_string(),
        path: PathBuf::from(name),
        flags,
        file_id,
        metadata: FsMetadata {
            size,
            ..FsMetadata::default()
        },
    }
}

fn filesystem() -> (DokanFs, Arc<CallCounts>) {
    let calls = Arc::new(CallCounts::default());
    let filesystem = CountingFilesystem {
        calls: Arc::clone(&calls),
    };
    let dokan = DokanFs::new(Box::new(filesystem), &MountConfig::new("NTFS", "Evidence"));
    (dokan, calls)
}

#[test]
fn open_handles_reuse_their_resolved_metadata() {
    let (filesystem, calls) = filesystem();
    let opened = filesystem.open_path("file.txt".into()).expect("file opens");

    assert_eq!(filesystem.file_info(&opened.context).file_size, 12);
    assert_eq!(filesystem.file_info(&opened.context).file_size, 12);
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 1);

    let reopened = filesystem
        .open_path("file.txt".into())
        .expect("cached file opens");
    assert!(reopened.context.node.lock().target.is_none());
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 1);

    let root = filesystem.open_path("".into()).expect("root opens");
    assert!(root.kind.is_dir());
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 2);
}

#[test]
fn missing_shell_probes_are_resolved_only_once() {
    let (filesystem, calls) = filesystem();
    for _ in 0..4 {
        assert!(filesystem.open_path("folder/desktop.ini".into()).is_err());
    }
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 1);
}

#[test]
fn directory_handles_load_their_listing_once() {
    let (filesystem, calls) = filesystem();
    let opened = filesystem.open_path("folder".into()).expect("folder opens");
    let mut node = opened.context.node.lock();
    let Some(OpenedTarget::Directory(directory)) = &mut node.target else {
        panic!("folder must open as a directory");
    };

    let (first_allocation, names, entries) = {
        let mut backend = filesystem.fs.lock().expect("filesystem lock");
        let entries = backend
            .opened_directory_entries(directory)
            .expect("first listing");
        (
            entries.as_ptr(),
            entries
                .iter()
                .map(|entry| entry.name.clone())
                .collect::<Vec<_>>(),
            entries.to_vec(),
        )
    };
    assert_eq!(
        names,
        ["visible.txt", "LongFileName.txt", "LONGFI~1.TXT", "$MFT"]
    );

    let second_allocation = {
        let mut backend = filesystem.fs.lock().expect("filesystem lock");
        backend
            .opened_directory_entries(directory)
            .expect("cached listing")
            .as_ptr()
    };
    assert_eq!(second_allocation, first_allocation);
    assert_eq!(calls.read_dir.load(Ordering::Relaxed), 1);

    filesystem.cache_directory_entries("folder", filter_entries(&entries));
    drop(node);
    let child = filesystem
        .open_path("folder/visible.txt".into())
        .expect("listed child opens from cached metadata");
    assert_eq!(filesystem.file_info(&child.context).file_size, 7);
    assert!(child.context.node.lock().target.is_none());
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 1);

    let mut backend = filesystem.fs();
    let mut child_node = child.context.node.lock();
    assert!(matches!(
        filesystem.ensure_target(&mut backend, &mut child_node),
        Ok(OpenedTarget::File(_))
    ));
    assert_eq!(calls.metadata.load(Ordering::Relaxed), 2);
}
