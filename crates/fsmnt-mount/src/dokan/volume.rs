//! The operations of a mounted volume, without the Dokan protocol.
//!
//! # Requests at the same time
//!
//! Dokany calls from several threads, and the filesystem orders its own operations.
//! The locks here only keep together what one request does in several steps. A request
//! takes them in this order, and leaves out those that it does not need:
//!
//! 1. The names in [`Paths`]: an open shares its path. A creation, a removal and a
//!    rename have their paths alone. A request takes these names one time.
//! 2. [`Node::share`] or [`Node::alone`]: a request with a handle shares the node, so
//!    the path and the open file stay valid. A rename, a removal and a change of the
//!    attributes have it alone. Only a request that has the names alone takes more
//!    than one node.
//! 3. [`Node::share_end`] or [`Node::keep_end`]: a write at a position shares the end
//!    of the file. An append and a change of the size keep it.
//! 4. The map of the [`Nodes`], and after it the state of a [`Node`].
//!
//! A request keeps the locks of the steps 1 to 3 while the filesystem works. They stop
//! only requests for the same names or the same file. It holds a lock of step 4 only to
//! copy or to change a value, and closes a file after it.
//!
//! A flush of the volume holds none of these locks, so the other requests go on.

mod write;

use std::sync::{Arc, Mutex, MutexGuard};

use dokan::{CreatedFile, DiskSpace, EntryKind, FileInfo, NtStatus, OperationResult};
use fsmnt_vfs::{FsEntry, FsError, FsMetadata, MountConfig, OpenedTarget, TargetFilesystem};

use super::convert::meta_to_file_info;
use super::node::{FileHandle, Node, Nodes};
use super::status::failed;
use crate::changes::Changes;
use crate::dokan::cache::{CachedMetadata, MetadataCache};
use crate::paths::Paths;
use crate::volume::{read_all, total_bytes};

pub(super) use write::CreateRequest;

/// Answers the callbacks that Dokan makes on several threads. The module
/// documentation tells the order of the locks.
pub(super) struct DokanFs {
    fs: Arc<dyn TargetFilesystem>,
    changes: Arc<Changes>,
    paths: Paths,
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

        let fs = Arc::from(fs);
        Self {
            changes: Changes::new(Arc::clone(&fs)),
            fs,
            paths: Paths::new(config.is_writable()),
            metadata: MetadataCache::new(),
            nodes: Mutex::new(Nodes::default()),
            filesystem_name: config.fsname.as_str().into(),
            volume_name: config.volname.as_str().into(),
            writable: config.is_writable(),
            total_bytes,
            free_bytes,
        }
    }

    /// Returns what the volume must store at some time.
    pub(super) fn changes(&self) -> Arc<Changes> {
        Arc::clone(&self.changes)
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
                let target = self.resolve_target(&path)?;
                (target.metadata().clone(), Some(Arc::new(target)))
            }
        };
        let is_dir = metadata.is_dir;
        let (context, _) = FileHandle::new(Node::new(path, metadata, target), None);
        Ok(CreatedFile {
            context,
            kind: entry_kind(is_dir),
            is_new: false,
        })
    }

    /// Resolve a target through the parser. A read-only volume records the
    /// result.
    fn resolve_target(&self, path: &str) -> OperationResult<OpenedTarget> {
        let result = self.fs.open(path);
        if !self.writable {
            match &result {
                Ok(target) => self.metadata.insert_found(path, target.metadata().clone()),
                Err(FsError::NotFound(_)) => self.metadata.insert_missing(path),
                Err(_) => {}
            }
        }
        result.map_err(failed("open", path))
    }

    /// Returns the parser state of a node, and makes it if there is none. The caller
    /// shares the node.
    fn target(&self, node: &Node) -> OperationResult<Arc<OpenedTarget>> {
        if let Some(target) = &node.lock().target {
            return Ok(Arc::clone(target));
        }
        let path = node.path().ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        // Another request can open it at the same time.
        Ok(node.keep_target(&Arc::new(self.resolve_target(&path)?)))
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
        let node = &handle.node;
        let shared = node.share();
        if self.writable {
            // The directory can have changed since the handle was opened.
            let path = node.lock().path.clone();
            let entries = self.fs.read_dir(&path).map_err(failed("list", &path))?;
            drop(shared);
            fsmnt_vfs::filter_entries(&entries)
                .map_err(failed("list", &path))?
                .all(visit);
            return Ok(());
        }

        let target = self.target(node)?;
        let OpenedTarget::Directory(directory) = &*target else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        let entries = self
            .fs
            .opened_directory_entries(directory)
            .map_err(failed("list", directory.path()))?;
        let visible =
            || fsmnt_vfs::filter_entries(entries).map_err(failed("list", directory.path()));
        self.cache_directory_entries(directory.path(), visible()?);
        visible()?.all(visit);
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
        let _shared = handle.node.share();
        let target = self.target(&handle.node)?;
        let OpenedTarget::File(file) = &*target else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        read_all(offset, buffer, |offset, buffer| {
            self.fs.read_open_file(file, offset, buffer)
        })
        .map_err(failed("read", file.path()))
    }

    pub(super) fn file_info(&self, handle: &FileHandle) -> FileInfo {
        if self.writable {
            let _shared = handle.node.share();
            return meta_to_file_info(&self.refreshed(&handle.node), true);
        }
        meta_to_file_info(&handle.node.lock().metadata, false)
    }

    /// Returns the metadata of a node on a writable volume, and stores them. The caller
    /// shares the node or has it alone.
    ///
    /// A removed file keeps the last known metadata.
    fn refreshed(&self, node: &Node) -> FsMetadata {
        let current = node.path().and_then(|path| self.fs.metadata(&path).ok());
        let mut state = node.lock();
        if let Some(metadata) = current {
            state.metadata = metadata;
        }
        state.metadata.clone()
    }

    pub(super) fn disk_space(&self) -> DiskSpace {
        let free_bytes = if self.writable {
            self.fs.free_space().unwrap_or(self.total_bytes)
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

#[cfg(test)]
mod tests;
