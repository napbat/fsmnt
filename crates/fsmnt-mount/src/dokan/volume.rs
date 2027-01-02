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

mod object;
mod write;

use std::sync::{Arc, Mutex, MutexGuard};

use dokan::{
    CreatedFile, DiskSpace, EntryKind, FileInfo, MountFlags, NtStatus, OperationResult,
    VolumeFeatures as Shown,
};
use fsmnt_vfs::{
    CaseRule, Detail, FsError, FsMetadata, MountConfig, OpenedTarget, TargetFilesystem,
    VolumeFeatures, VolumeInfo,
};
use tracing::warn;

use super::node::{FileHandle, Node, Nodes};
use super::status::failed;
use crate::changes::Changes;
use crate::dokan::cache::{CachedMetadata, MetadataCache};
use crate::paths::Paths;
use crate::volume::{read_all, total_bytes};

pub(super) use write::CreateRequest;

/// The longest name that Windows expects. A filesystem can have a shorter limit.
const DEFAULT_NAME: u32 = 255;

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
    /// The longest name of a file, in units of UTF-16.
    pub(super) name_length: u32,
    /// Whether `a` and `A` can be two files.
    knows_case: bool,
    /// What the filesystem can store.
    stored: VolumeFeatures,
}

impl DokanFs {
    pub(super) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        let total_bytes = total_bytes(&*fs, config);

        // Query free space from the filesystem (may involve reading the
        // allocation bitmap). Falls back to the full volume size.
        let free_bytes = fs.free_space().unwrap_or(total_bytes);

        let info = fs.volume_info().unwrap_or_else(|error| {
            warn!(%error, "could not read the limits of the volume");
            VolumeInfo::default()
        });
        let fs = Arc::from(fs);
        Self {
            changes: Changes::new(Arc::clone(&fs)),
            fs,
            paths: Paths::new(config.is_writable()),
            metadata: MetadataCache::new(),
            nodes: Mutex::new(Nodes::default()),
            filesystem_name: config.fsname.as_str().into(),
            volume_name: if config.volname.is_empty() {
                info.label.clone().known().unwrap_or_default().into()
            } else {
                config.volname.as_str().into()
            },
            writable: config.is_writable(),
            total_bytes,
            free_bytes,
            // A limit in bytes is right for a name in ASCII.
            name_length: info
                .name_limit
                .known()
                .map_or(DEFAULT_NAME, |limit| limit.length.min(DEFAULT_NAME)),
            knows_case: matches!(
                info.case_rule,
                Detail::Known(CaseRule::Sensitive | CaseRule::PerDirectory)
            ),
            stored: info.features,
        }
    }

    /// Returns whether the filesystem has a feature.
    fn has(&self, feature: VolumeFeatures) -> bool {
        self.stored.contains(feature)
    }

    /// Returns what the driver must know about the volume.
    pub(super) fn mount_flags(&self) -> MountFlags {
        let mut flags = MountFlags::empty();
        flags.set(MountFlags::WRITE_PROTECT, !self.writable);
        flags.set(
            MountFlags::ALT_STREAM,
            self.has(VolumeFeatures::NAMED_STREAMS),
        );
        // Without this, the driver takes `a` and `A` for one file, with one cache.
        flags.set(MountFlags::CASE_SENSITIVE, self.knows_case);
        flags
    }

    /// Returns the features that programs can use.
    ///
    /// Dokany passes no request for hard links, links, holes, compression, encryption and
    /// extended attributes. So the volume does not claim them, also if the filesystem has
    /// them.
    pub(super) fn features(&self) -> Shown {
        let mut features = Shown::CASE_PRESERVED_NAMES | Shown::UNICODE_ON_DISK;
        features.set(Shown::CASE_SENSITIVE_SEARCH, self.knows_case);
        features.set(
            Shown::NAMED_STREAMS,
            self.has(VolumeFeatures::NAMED_STREAMS),
        );
        features.set(
            Shown::PERSISTENT_ACLS,
            self.has(VolumeFeatures::SECURITY_DESCRIPTORS),
        );
        features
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
        let result = self.open_target(path);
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

    /// Call `visit` with the name and the metadata of each visible entry of an open
    /// directory, until it returns `false`.
    pub(super) fn list(
        &self,
        handle: &FileHandle,
        visit: impl FnMut(&str, &FsMetadata) -> bool,
    ) -> OperationResult<()> {
        let node = &handle.node;
        let _shared = node.share();
        let target = if self.writable {
            // The directory can have changed since the handle was opened. An open directory
            // also stops its own rename on some hosts, so the node does not keep it.
            let path = node.path().ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            Arc::new(self.fs.open(&path).map_err(failed("list", &path))?)
        } else {
            self.target(node)?
        };
        let OpenedTarget::Directory(directory) = &*target else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        self.visit_entries(directory, visit)
            .map_err(failed("list", directory.path()))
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
            return self.describe(&handle.node, &self.refreshed(&handle.node));
        }
        let metadata = handle.node.lock().metadata.clone();
        self.describe(&handle.node, &metadata)
    }

    /// Returns the metadata of a node on a writable volume, and stores them. The caller
    /// shares the node or has it alone.
    ///
    /// A removed file keeps the last known metadata.
    fn refreshed(&self, node: &Node) -> FsMetadata {
        let current = node.path().and_then(|path| self.metadata(&path).ok());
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
