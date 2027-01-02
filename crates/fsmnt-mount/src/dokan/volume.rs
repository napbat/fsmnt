//! The operations of a mounted volume, without the Dokan protocol.

mod write;

use std::sync::{Arc, Mutex, MutexGuard};

use dokan::{CreatedFile, DiskSpace, EntryKind, FileInfo, NtStatus, OperationResult};
use fsmnt_vfs::{FsEntry, FsError, FsMetadata, MountConfig, OpenedTarget, TargetFilesystem};

use super::convert::meta_to_file_info;
use super::node::{FileHandle, Node, NodeState, Nodes};
use super::status::failed;
use crate::dokan::cache::{CachedMetadata, MetadataCache};
use crate::volume::{SharedFilesystem, read_all, total_bytes};

pub(super) use write::CreateRequest;

/// Answers the callbacks that Dokan makes on several threads.
///
/// An operation that needs more than one lock takes them in the order of the
/// fields, and the lock of a [`Node`] last. Only the first lock stays during the
/// work of the filesystem.
pub(super) struct DokanFs {
    fs: SharedFilesystem,
    /// The metadata of recent paths. Only a read-only volume uses it: there a
    /// path never changes.
    metadata: MetadataCache,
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
    pub(super) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        let total_bytes = total_bytes(&*fs, config);

        // Query free space from the filesystem (may involve reading the
        // allocation bitmap). Falls back to the full volume size.
        let free_bytes = fs.free_space().unwrap_or(total_bytes);

        Self {
            fs: SharedFilesystem::new(fs, config),
            metadata: MetadataCache::new(),
            nodes: Mutex::new(Nodes::default()),
            filesystem_name: config.fsname.as_str().into(),
            volume_name: config.volname.as_str().into(),
            writable: config.is_writable(),
            total_bytes,
            free_bytes,
        }
    }

    fn nodes(&self) -> MutexGuard<'_, Nodes> {
        self.nodes.lock().unwrap()
    }

    /// Open an existing `path` of a read-only volume, reusing metadata learned
    /// from a directory listing when possible and deferring parser state until
    /// an operation needs it.
    pub(super) fn open_path(&self, path: Box<str>) -> OperationResult<CreatedFile<FileHandle>> {
        let cached = self.metadata.get(&path);
        let (metadata, target) = match cached {
            Some(CachedMetadata::Found(metadata)) => (metadata, None),
            Some(CachedMetadata::Missing) => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
            None => {
                let target = self.resolve_target(&*self.fs.read(), &path)?;
                (target.metadata().clone(), Some(Arc::new(target)))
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
    fn resolve_target(
        &self,
        fs: &dyn TargetFilesystem,
        path: &str,
    ) -> OperationResult<OpenedTarget> {
        let result = fs.open(path);
        if !self.writable {
            match &result {
                Ok(target) => self.metadata.insert_found(path, target.metadata().clone()),
                Err(FsError::NotFound(_)) => self.metadata.insert_missing(path),
                Err(_) => {}
            }
        }
        result.map_err(failed("open", path))
    }

    /// Returns the parser state of a node, and makes it if there is none.
    fn target(&self, fs: &dyn TargetFilesystem, node: &Node) -> OperationResult<Arc<OpenedTarget>> {
        let path = {
            let node = node.lock();
            if let Some(target) = &node.target {
                return Ok(Arc::clone(target));
            }
            if node.removed {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            node.path.clone()
        };
        // No change can run now, so the path stays the same.
        let target = Arc::new(self.resolve_target(fs, &path)?);
        // Another request can have opened it in between.
        Ok(Arc::clone(node.lock().target.get_or_insert(target)))
    }

    /// Seed child metadata from the listing that already supplied it.
    fn cache_directory_entries<'a>(
        &self,
        parent: &str,
        entries: impl IntoIterator<Item = &'a FsEntry>,
    ) {
        for entry in entries {
            let path = if parent.is_empty() {
                entry.name.clone()
            } else {
                format!("{parent}/{}", entry.name)
            };
            self.metadata.insert_found(&path, entry.metadata.clone());
        }
    }

    /// Call `visit` for each visible entry of an open directory, until it
    /// returns `false`.
    pub(super) fn list(
        &self,
        handle: &FileHandle,
        visit: impl FnMut(&FsEntry) -> bool,
    ) -> OperationResult<()> {
        let fs = self.fs.read();
        if self.writable {
            // The directory can have changed since the handle was opened.
            let path = handle.node.lock().path.clone();
            let entries = fs.read_dir(&path).map_err(failed("list", &path))?;
            drop(fs);
            fsmnt_vfs::filter_entries(&entries).all(visit);
            return Ok(());
        }

        let target = self.target(&*fs, &handle.node)?;
        let OpenedTarget::Directory(directory) = &*target else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        let entries = fs
            .opened_directory_entries(directory)
            .map_err(failed("list", directory.path()))?;
        self.cache_directory_entries(directory.path(), fsmnt_vfs::filter_entries(entries));
        fsmnt_vfs::filter_entries(entries).all(visit);
        Ok(())
    }

    /// Read from an open file, and return the number of bytes read. It is short
    /// only at the end of the file.
    pub(super) fn read(
        &self,
        handle: &FileHandle,
        offset: u64,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        let fs = self.fs.read();
        let target = self.target(&*fs, &handle.node)?;
        let OpenedTarget::File(file) = &*target else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        read_all(offset, buffer, |offset, buffer| {
            fs.read_open_file(file, offset, buffer)
        })
        .map_err(failed("read", file.path()))
    }

    pub(super) fn file_info(&self, handle: &FileHandle) -> FileInfo {
        if self.writable {
            let metadata = refreshed(&*self.fs.read(), &handle.node);
            return meta_to_file_info(&metadata, true);
        }
        meta_to_file_info(&handle.node.lock().metadata, false)
    }

    pub(super) fn disk_space(&self) -> DiskSpace {
        let free_bytes = if self.writable {
            self.fs.read().free_space().unwrap_or(self.total_bytes)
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

/// Returns the metadata of a node on a writable volume, and stores them.
///
/// A removed file keeps the last known metadata.
fn refreshed(fs: &dyn TargetFilesystem, node: &Node) -> FsMetadata {
    let (path, is_removed) = {
        let node = node.lock();
        (node.path.clone(), node.removed)
    };
    let current = if is_removed {
        None
    } else {
        fs.metadata(&path).ok()
    };
    let mut node = node.lock();
    if let Some(metadata) = current {
        node.metadata = metadata;
    }
    node.metadata.clone()
}

#[cfg(test)]
mod tests;
