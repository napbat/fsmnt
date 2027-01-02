//! Listings and file references in a namespace.

use alloc::string::String;
use core::ops::ControlFlow;

use super::{
    MountNamespace, NamespaceDirectory, NamespaceFile, canonical_path, directory_metadata,
};
use crate::{
    FileKind, FileRef, FsError, FsMetadata, FsResult, ListDetail, ListEntry, ListOutcome,
    ListPosition, OpenedDirectory, OpenedFile, TargetFilesystem,
};

/// A file of the namespace in the filesystem that holds it.
pub(super) struct Placed<'a> {
    pub(super) filesystem: &'a dyn TargetFilesystem,
    mount_point: Option<String>,
    /// The path in the namespace.
    path: &'a str,
    target: PlacedTarget<'a>,
}

enum PlacedTarget<'a> {
    Path(String),
    File(&'a OpenedFile),
    Directory(&'a OpenedDirectory),
    /// A directory that only leads to a mount point.
    Synthetic,
}

impl Placed<'_> {
    pub(super) const fn is_synthetic(&self) -> bool {
        matches!(self.target, PlacedTarget::Synthetic)
    }

    /// Returns the file for its filesystem. A synthetic directory has none, and gives the
    /// root.
    pub(super) fn inner(&self) -> FileRef<'_> {
        match &self.target {
            PlacedTarget::Path(path) => FileRef::Path(path),
            PlacedTarget::File(file) => FileRef::File(file),
            PlacedTarget::Directory(directory) => FileRef::Directory(directory),
            PlacedTarget::Synthetic => FileRef::Path(""),
        }
    }

    pub(super) const fn path(&self) -> &str {
        self.path
    }

    pub(super) fn mount_point(&self) -> Option<&str> {
        self.mount_point.as_deref()
    }

    /// Makes a handle of this namespace from a handle of the filesystem.
    pub(super) fn wrap(self, file: OpenedFile) -> FsResult<OpenedFile> {
        let metadata = file.metadata().clone();
        let context = NamespaceFile {
            mount_point: self.mount_point,
            file,
        };
        Ok(OpenedFile::new(self.path, metadata, context)?)
    }
}

impl MountNamespace {
    /// Finds the filesystem that holds a file.
    pub(super) fn place<'a>(&'a self, file: FileRef<'a>) -> FsResult<Placed<'a>> {
        let (mount_point, target) = match file {
            FileRef::Path(path) => {
                let path = canonical_path(path)?;
                let route = self.route(&path);
                let is_mount_point = route.mount_point.as_deref() == Some(path.as_str());
                let filesystem = self.filesystem(route.mount_point.as_deref());
                let is_synthetic = !is_mount_point
                    && self.has_mounted_descendant(&path)
                    && !filesystem.try_exists(&route.relative)?;
                let target = if is_synthetic {
                    PlacedTarget::Synthetic
                } else {
                    PlacedTarget::Path(route.relative)
                };
                (route.mount_point, target)
            }
            FileRef::File(file) => {
                let context = NamespaceFile::of(file)?;
                let target = PlacedTarget::File(&context.file);
                (context.mount_point.clone(), target)
            }
            FileRef::Directory(directory) => match directory.context()? {
                NamespaceDirectory::Backing {
                    mount_point,
                    directory,
                } => (mount_point.clone(), PlacedTarget::Directory(directory)),
                NamespaceDirectory::Synthetic => (None, PlacedTarget::Synthetic),
            },
        };
        Ok(Placed {
            filesystem: self.filesystem(mount_point.as_deref()),
            mount_point,
            path: file.path(),
            target,
        })
    }

    /// Returns the next level of each mount point below `parent`, one time for each name,
    /// and the filesystem if it is mounted there.
    fn mounted_names<'a>(
        &'a self,
        parent: &'a str,
    ) -> impl Iterator<Item = (&'a str, Option<&'a dyn TargetFilesystem>)> {
        let names = move || {
            self.mounts
                .iter()
                .filter_map(move |(mount_point, filesystem)| {
                    let rest = if parent.is_empty() {
                        mount_point.as_str()
                    } else {
                        mount_point.strip_prefix(parent)?.strip_prefix('/')?
                    };
                    let (name, is_exact) = match rest.split_once('/') {
                        Some((name, _)) => (name, false),
                        None => (rest, true),
                    };
                    Some((name, is_exact.then_some(&**filesystem)))
                })
        };
        names()
            .enumerate()
            .filter(move |(index, (name, _))| names().take(*index).all(|(other, _)| other != *name))
            .map(move |(_, (name, _))| {
                let mounted = names().find(|(other, mounted)| *other == name && mounted.is_some());
                (name, mounted.and_then(|(_, mounted)| mounted))
            })
    }

    /// Gives the entries of the directory first, without those that a mount covers, and
    /// then the mount points. These have the positions after [`ListPosition::MAX`].
    pub(super) fn list(
        &self,
        directory: &OpenedDirectory,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut dyn FnMut(&ListEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<ListOutcome> {
        let path = canonical_path(directory.path())?;
        let own = ListPosition::MAX.to_raw();
        if let NamespaceDirectory::Backing {
            mount_point,
            directory,
        } = directory.context()?
            && from.to_raw() <= own
        {
            let mut is_nested = false;
            let outcome = self
                .filesystem(mount_point.as_deref())
                .list_open_directory(directory, from, detail, &mut |entry| {
                    if entry.next.to_raw() > own {
                        is_nested = true;
                        return ControlFlow::Break(());
                    }
                    if self
                        .mounted_names(&path)
                        .any(|(name, _)| name == entry.name)
                    {
                        return ControlFlow::Continue(());
                    }
                    visit(entry)
                })?;
            if is_nested {
                // The positions of both would be the same numbers.
                return Err(FsError::Unsupported("list a namespace in a namespace"));
            }
            if outcome == ListOutcome::Stopped {
                return Ok(outcome);
            }
        }
        let first = from.to_raw().saturating_sub(own);
        let first = usize::try_from(first).unwrap_or(usize::MAX);
        for ((name, mounted), next) in self.mounted_names(&path).zip(own + 1..).skip(first) {
            if next > ListPosition::MAX_COMBINED.to_raw() {
                return Err(FsError::Unsupported("list a directory with so many mounts"));
            }
            let metadata: FsMetadata = match mounted {
                Some(filesystem) => filesystem.metadata("")?,
                None => directory_metadata(),
            };
            let mut entry = ListEntry::new(name, ListPosition::from_raw(next));
            entry.kind = Some(FileKind::Directory);
            entry.metadata = Some(&metadata);
            if visit(&entry).is_break() {
                return Ok(ListOutcome::Stopped);
            }
        }
        Ok(ListOutcome::End)
    }
}
