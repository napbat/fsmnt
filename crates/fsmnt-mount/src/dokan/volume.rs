//! The operations of a mounted volume, without the Dokan protocol.

mod write;

use std::sync::{Mutex, MutexGuard};

use dokan::{CreatedFile, DiskSpace, EntryKind, FileInfo, NtStatus, OperationResult};
use fsmnt_vfs::{FsEntry, FsError, MountConfig, OpenedTarget, TargetFilesystem};
use tracing::warn;

use super::convert::meta_to_file_info;
use super::node::{FileHandle, Node, NodeState, Nodes};
use super::status::status;
use crate::dokan::cache::{CachedMetadata, MetadataCache};

pub(super) use write::CreateRequest;

type Filesystem = Box<dyn TargetFilesystem>;

/// Wraps a [`TargetFilesystem`] behind a [`Mutex`] so Dokan's
/// multi-threaded callbacks can safely access it.
///
/// An operation that needs more than one lock takes them in the order of the
/// fields, and the lock of a [`Node`] last.
pub(super) struct DokanFs {
    fs: Mutex<Filesystem>,
    /// The metadata of recent paths. Only a read-only volume uses it: there a
    /// path never changes.
    metadata: Mutex<MetadataCache>,
    /// The open files of a writable volume.
    nodes: Mutex<Nodes>,
    pub(super) filesystem_name: Box<str>,
    pub(super) volume_name: Box<str>,
    pub(super) writable: bool,
    total_bytes: u64,
    /// The free space of a read-only volume. It cannot change there.
    free_bytes: u64,
}

impl DokanFs {
    pub(super) fn new(mut fs: Filesystem, config: &MountConfig) -> Self {
        // Use the caller-provided partition size as the total if available,
        // otherwise fall back to the filesystem's reported size.
        let total_bytes = if config.total_bytes > 0 {
            config.total_bytes
        } else {
            fs.total_size().unwrap_or(0)
        };

        // Query free space from the filesystem (may involve reading the
        // allocation bitmap). Falls back to the full volume size.
        let free_bytes = fs.free_space().unwrap_or(total_bytes);

        Self {
            fs: Mutex::new(fs),
            metadata: Mutex::new(MetadataCache::new()),
            nodes: Mutex::new(Nodes::default()),
            filesystem_name: config.fsname.as_str().into(),
            volume_name: config.volname.as_str().into(),
            writable: config.is_writable(),
            total_bytes,
            free_bytes,
        }
    }

    fn fs(&self) -> MutexGuard<'_, Filesystem> {
        self.fs.lock().unwrap()
    }

    fn nodes(&self) -> MutexGuard<'_, Nodes> {
        self.nodes.lock().unwrap()
    }

    /// Open an existing `path` of a read-only volume, reusing metadata learned
    /// from a directory listing when possible and deferring parser state until
    /// an operation needs it.
    pub(super) fn open_path(&self, path: Box<str>) -> OperationResult<CreatedFile<FileHandle>> {
        let cached = self.metadata.lock().unwrap().get(&path);
        let (metadata, target) = match cached {
            Some(CachedMetadata::Found(metadata)) => (metadata, None),
            Some(CachedMetadata::Missing) => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
            None => {
                let target = self.resolve_target(&mut self.fs(), &path)?;
                (target.metadata().clone(), Some(target))
            }
        };
        let is_dir = metadata.is_dir;
        Ok(CreatedFile {
            context: FileHandle::new(Node::new(path, metadata, target)),
            kind: entry_kind(is_dir),
            is_new: false,
        })
    }

    /// Resolve a target through the parser. A read-only volume records the
    /// result.
    fn resolve_target(&self, fs: &mut Filesystem, path: &str) -> OperationResult<OpenedTarget> {
        let result = fs.open(path);
        if !self.writable {
            let mut cache = self.metadata.lock().unwrap();
            match &result {
                Ok(target) => cache.insert_found(path, target.metadata().clone()),
                Err(FsError::NotFound(_)) => cache.insert_missing(path),
                Err(_) => {}
            }
        }
        result.map_err(|error| open_error_status(path, &error))
    }

    /// Materialize parser state for a node created from known metadata.
    fn ensure_target<'node>(
        &self,
        fs: &mut Filesystem,
        node: &'node mut NodeState,
    ) -> OperationResult<&'node mut OpenedTarget> {
        if node.target.is_none() {
            if node.removed {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            node.target = Some(self.resolve_target(fs, &node.path)?);
        }
        node.target.as_mut().ok_or(NtStatus::UNSUCCESSFUL)
    }

    /// Seed child metadata from the listing that already supplied it.
    fn cache_directory_entries<'a>(
        &self,
        parent: &str,
        entries: impl IntoIterator<Item = &'a FsEntry>,
    ) {
        let mut cache = self.metadata.lock().unwrap();
        for entry in entries {
            let path = if parent.is_empty() {
                entry.name.clone()
            } else {
                format!("{parent}/{}", entry.name)
            };
            cache.insert_found(&path, entry.metadata.clone());
        }
    }

    /// Call `visit` for each visible entry of an open directory, until it
    /// returns `false`.
    pub(super) fn list(
        &self,
        handle: &FileHandle,
        visit: impl FnMut(&FsEntry) -> bool,
    ) -> OperationResult<()> {
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        let failed = |path: &str, error: &FsError| {
            warn!(%path, %error, "failed to list the contents of a directory");
            status(error)
        };
        if self.writable {
            // The directory can have changed since the handle was opened.
            let path = node.path.clone();
            drop(node);
            let entries = fs.read_dir(&path).map_err(|error| failed(&path, &error))?;
            drop(fs);
            fsmnt_vfs::filter_entries(&entries).all(visit);
            return Ok(());
        }

        let path = node.path.clone();
        let OpenedTarget::Directory(directory) = self.ensure_target(&mut fs, &mut node)? else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        let entries = fs
            .opened_directory_entries(directory)
            .map_err(|error| failed(&path, &error))?;
        drop(fs);
        self.cache_directory_entries(&path, fsmnt_vfs::filter_entries(entries));
        fsmnt_vfs::filter_entries(entries).all(visit);
        Ok(())
    }

    /// Read from an open file, and return the number of bytes read.
    pub(super) fn read(
        &self,
        handle: &FileHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        let path = node.path.clone();
        let OpenedTarget::File(file) = self.ensure_target(&mut fs, &mut node)? else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        fs.read_open_file(file, offset, buffer).map_err(|error| {
            warn!(%path, offset, %error, "failed to read from the mounted volume");
            status(&error)
        })
    }

    pub(super) fn file_info(&self, handle: &FileHandle) -> FileInfo {
        if self.writable {
            let mut fs = self.fs();
            let mut node = handle.node.lock();
            refresh(&mut fs, &mut node);
            return meta_to_file_info(&node.metadata, true);
        }
        meta_to_file_info(&handle.node.lock().metadata, false)
    }

    pub(super) fn disk_space(&self) -> DiskSpace {
        let free_bytes = if self.writable {
            self.fs().free_space().unwrap_or(self.total_bytes)
        } else {
            self.free_bytes
        };
        DiskSpace {
            total: self.total_bytes,
            free: free_bytes,
            available: free_bytes,
        }
    }
}

fn entry_kind(is_dir: bool) -> EntryKind {
    if is_dir {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

/// Update the metadata of a node on a writable volume.
///
/// A removed file keeps the last known metadata.
fn refresh(fs: &mut Filesystem, node: &mut NodeState) {
    if !node.removed
        && let Ok(metadata) = fs.metadata(&node.path)
    {
        node.metadata = metadata;
    }
}

/// Translate normal namespace lookup outcomes without logging them as
/// backend failures.
fn open_error_status(path: &str, error: &FsError) -> NtStatus {
    if matches!(error, FsError::Io(_) | FsError::Filesystem(_)) {
        warn!(%path, %error, "failed to open a filesystem target");
    }
    status(error)
}

#[cfg(test)]
mod tests;
