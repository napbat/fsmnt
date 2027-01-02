//! Changes to a mounted volume.

use std::ops::ControlFlow;
use std::sync::{Arc, RwLockWriteGuard};

use dokan::{
    AccessRights, CreateDisposition, CreateOptions, CreatedFile, FileAttributes, NtStatus,
    OperationResult, SecurityInformation,
};
use fsmnt_vfs::{
    FileRef, FsError, FsMetadata, FsResult, MetadataChange, NewEntry, NewKind, OpenedFile,
    OpenedTarget, VolumeFeatures, WritableFilesystem,
};
use tracing::warn;

use super::{DokanFs, FileHandle, Node, entry_kind};
use crate::changes::Change;
use crate::dokan::convert::attribute_change;
use crate::dokan::node::Below;
use crate::dokan::security;
use crate::dokan::status::{failed, failed_to_make, status};
use crate::paths::{PathLock, rest_below};
use crate::volume::write_all;

/// The rights that let a handle change the content of a file.
const WRITE_ACCESS: AccessRights = AccessRights::WRITE_DATA
    .union(AccessRights::APPEND_DATA)
    .union(AccessRights::GENERIC_WRITE)
    .union(AccessRights::GENERIC_ALL);

/// The parts of a create or open request that a volume uses.
#[derive(Clone)]
pub(crate) struct CreateRequest {
    pub(crate) access: AccessRights,
    pub(crate) attributes: FileAttributes,
    pub(crate) disposition: CreateDisposition,
    pub(crate) options: CreateOptions,
    /// The security descriptor of a new object, if the program has one for it.
    pub(crate) security: Option<Vec<u8>>,
}

impl CreateRequest {
    fn writes(&self) -> bool {
        self.access.intersects(WRITE_ACCESS)
    }

    /// Returns whether the request changes an object that exists.
    fn changes_existing(&self) -> bool {
        self.writes() || self.disposition.replaces_existing()
    }
}

impl DokanFs {
    /// Create or open `path`, as `request` asks for.
    pub(crate) fn create(
        &self,
        path: Box<str>,
        request: &CreateRequest,
    ) -> OperationResult<CreatedFile<FileHandle>> {
        if !self.writable {
            // Reject any open that implies writing or deletion.
            if request.disposition.replaces_existing()
                || request.disposition == CreateDisposition::Create
                || request.options.contains(CreateOptions::DELETE_ON_CLOSE)
            {
                return Err(NtStatus::ACCESS_DENIED);
            }
            return self.open_path(path);
        }

        self.create_writable(path, request)
    }

    fn create_writable(
        &self,
        path: Box<str>,
        request: &CreateRequest,
    ) -> OperationResult<CreatedFile<FileHandle>> {
        // Most requests open an object that exists, or look for a file that is not
        // there. They do not wait for each other.
        if !request.disposition.replaces_existing()
            && request.disposition != CreateDisposition::Create
        {
            let _name = self.paths.share(&path);
            match self.existing(&path)? {
                Some(metadata) => return self.open_existing(path, metadata, request),
                None if !request.disposition.creates_missing() => {
                    return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                }
                None => {}
            }
        }

        // Another request can have created the object in between. A new stream can need a
        // new file.
        let _name = self.paths.change(self.split(&path).0);
        match self.existing(&path)? {
            Some(metadata) => self.open_existing(path, metadata, request),
            None => self.create_new(path, request),
        }
    }

    /// Makes a handle for an object. The caller has the path, so the object stays there.
    fn register(
        &self,
        path: Box<str>,
        metadata: FsMetadata,
        file: Option<OpenedFile>,
        created: bool,
    ) -> CreatedFile<FileHandle> {
        let is_dir = metadata.is_dir;
        let file = file.map(|file| Arc::new(OpenedTarget::File(file)));
        let (context, unused) = {
            let mut nodes = self.nodes();
            let node = nodes.get(&path).unwrap_or_else(|| {
                let node = Node::new(path.clone(), metadata.clone(), None);
                nodes.insert(path, &node);
                node
            });
            node.lock().metadata = metadata;
            // Until the handle counts, `release` must not see the node.
            FileHandle::new(node, file)
        };
        drop(unused);
        CreatedFile {
            context,
            kind: entry_kind(is_dir),
            is_new: created,
        }
    }

    /// Returns the metadata of `path`, or `None` if nothing is there.
    fn existing(&self, path: &str) -> OperationResult<Option<FsMetadata>> {
        match self.metadata(path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(FsError::NotFound(_)) => Ok(None),
            Err(error) => Err(failed("open", path)(error)),
        }
    }

    /// Opens an object that exists. The caller has the path alone if the request
    /// replaces the content.
    fn open_existing(
        &self,
        path: Box<str>,
        metadata: FsMetadata,
        request: &CreateRequest,
    ) -> OperationResult<CreatedFile<FileHandle>> {
        self.check_existing(&path, &metadata, request)?;
        if metadata.is_dir || !request.changes_existing() {
            return Ok(self.register(path, metadata, None, false));
        }
        let writer = self.writer()?;
        let file = self.open_writable(writer, &path);
        let file = file.map_err(failed("open", &path))?;
        if !request.disposition.replaces_existing() {
            return Ok(self.register(path, metadata, Some(file), false));
        }

        let writer = self.change()?;
        // Other programs can have the file open. Their requests wait, so none of them
        // writes at the old end of the file.
        let node = self.nodes().get(&path);
        let alone = node.as_ref().map(|node| node.alone());
        writer
            .set_open_file_size(&file, 0)
            .map_err(failed("resize", &path))?;
        if self.split(&path).1.is_none() {
            self.remove_streams(&*writer, &path);
            set_new_attributes(&*writer, &path, request.attributes, &metadata);
        }
        let metadata = self.metadata(&path).map_err(failed("open", &path))?;
        drop(alone);
        Ok(self.register(path, metadata, Some(file), false))
    }

    /// Creates the object that `request` names. The caller has the path alone.
    fn create_new(
        &self,
        path: Box<str>,
        request: &CreateRequest,
    ) -> OperationResult<CreatedFile<FileHandle>> {
        if !request.disposition.creates_missing() {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        let directory = request.options.contains(CreateOptions::DIRECTORY_FILE);
        if directory && request.disposition.replaces_existing() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let writer = self.change()?;
        let file = self
            .make(&*writer, &path, directory, request)
            .map_err(failed_to_make("create", &path))?;
        let metadata = self.metadata(&path).map_err(failed("open", &path))?;
        Ok(self.register(path, metadata, file, true))
    }

    /// Makes a file, a directory or a stream. A stream of a file that does not exist makes
    /// both, as on NTFS.
    fn make(
        &self,
        writer: &dyn WritableFilesystem,
        path: &str,
        directory: bool,
        request: &CreateRequest,
    ) -> FsResult<Option<OpenedFile>> {
        let (file, stream) = self.split(path);
        if let Some(name) = stream
            && self.fs.try_exists(file)?
        {
            let stream = writer.open_stream_writable(FileRef::Path(file), name, true)?;
            return Ok(Some(stream));
        }
        let kind = if directory && stream.is_none() {
            NewKind::Directory
        } else {
            NewKind::File
        };
        let mut new = NewEntry::new(kind);
        new.security = request
            .security
            .as_deref()
            .filter(|_| self.has(VolumeFeatures::SECURITY_DESCRIPTORS));
        let made = match writer.create_entry(file, &new) {
            // The filesystem has descriptors, but cannot change them.
            Err(FsError::Unsupported(_)) if new.security.is_some() => {
                writer.create_entry(file, &NewEntry::new(kind))?
            }
            made => made?,
        };
        set_new_attributes(writer, file, request.attributes, &FsMetadata::default());
        let Some(name) = stream else {
            return Ok(made);
        };
        drop(made);
        let stream = writer.open_stream_writable(FileRef::Path(file), name, true)?;
        Ok(Some(stream))
    }

    /// Removes the streams of a file whose content another file replaces. NTFS does the
    /// same. The caller has the path alone.
    fn remove_streams(&self, writer: &dyn WritableFilesystem, path: &str) {
        if !self.has(VolumeFeatures::NAMED_STREAMS) {
            return;
        }
        let mut names = Vec::new();
        let listed = self.fs.list_streams(FileRef::Path(path), &mut |entry| {
            names.push(entry.name.to_string());
            ControlFlow::Continue(())
        });
        let open = self.open_streams(path);
        let _alone = closed(open.iter().map(|below| &below.node));
        let removed = listed.and_then(|()| {
            names
                .iter()
                .try_for_each(|name| writer.remove_stream(FileRef::Path(path), name))
        });
        match removed {
            Ok(()) => self.forget_streams(&open),
            // The new content is there already.
            Err(error) => {
                warn!(%path, %error, "could not remove the streams of a replaced file");
            }
        }
    }

    /// Returns the open streams of a file. The caller has the path alone.
    fn open_streams(&self, path: &str) -> Vec<Below> {
        if self.has(VolumeFeatures::NAMED_STREAMS) {
            self.nodes().streams_of(path)
        } else {
            Vec::new()
        }
    }

    /// Records that open streams are not there any more.
    fn forget_streams(&self, streams: &[Below]) {
        let mut nodes = self.nodes();
        for below in streams {
            below.node.lock().removed = true;
            nodes.remove(&below.path);
        }
    }

    /// Returns the write side for a change.
    fn change(&self) -> OperationResult<Change<'_>> {
        self.writer()?;
        self.changes.begin().map_err(|error| status(&error))
    }

    /// Returns the write side of a writable volume, for a request without a change.
    fn writer(&self) -> OperationResult<&dyn WritableFilesystem> {
        if !self.writable {
            return Err(NtStatus::ACCESS_DENIED);
        }
        crate::volume::writer(&*self.fs).map_err(|error| status(&error))
    }

    /// Takes the path of a node alone, and `to` with it. Returns `None` if the object is
    /// not there any more.
    fn change_path(&self, node: &Node, to: Option<&str>) -> Option<(PathLock<'_>, Box<str>)> {
        loop {
            let path = node.path()?;
            let names = match to {
                Some(to) => self.paths.change_both(&path, to),
                None => self.paths.change(&path),
            };
            // A rename can have moved the node before this request got the path.
            if node.path()? == path {
                return Some((names, path));
            }
        }
    }

    /// Write `data`, and return the number of bytes written.
    ///
    /// `offset` is `None` for the end of the file. A paging write stores cached
    /// pages, so it must not make the file longer.
    pub(crate) fn write(
        &self,
        handle: &FileHandle,
        offset: Option<u64>,
        data: &[u8],
        paging: bool,
    ) -> OperationResult<usize> {
        let writer = self.change()?;
        let node = &handle.node;
        let _shared = node.share();
        let Some(offset) = offset else {
            let _end = node.keep_end();
            return self.write_at(&*writer, node, self.size(node)?, data);
        };
        let _end = node.share_end();
        let data = if paging {
            let rest = self.size(node)?.saturating_sub(offset);
            let limit = usize::try_from(rest).unwrap_or(usize::MAX);
            &data[..data.len().min(limit)]
        } else {
            data
        };
        self.write_at(&*writer, node, offset, data)
    }

    /// Returns the current size of a file. The caller shares the node.
    fn size(&self, node: &Node) -> OperationResult<u64> {
        let path = node.path().ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let metadata = self.metadata(&path).map_err(failed("open", &path))?;
        Ok(metadata.size)
    }

    /// Make a file durable.
    pub(crate) fn flush(&self, handle: &FileHandle) -> OperationResult<()> {
        self.writer()?;
        {
            let _shared = handle.node.share();
            let target = {
                let state = handle.node.lock();
                state.target.clone().filter(|_| state.writable)
            };
            if let Some(OpenedTarget::File(file)) = target.as_deref() {
                let stored = self.changes.sync_file(file);
                return stored.map_err(failed("flush", file.path()));
            }
        }
        // Each program that wrote to it closed it. Its changes are somewhere in the volume.
        self.changes.sync().map_err(failed("flush", "the volume"))
    }

    /// Cut a file to `size` bytes, or extend it.
    pub(crate) fn set_size(&self, handle: &FileHandle, size: u64) -> OperationResult<()> {
        let writer = self.change()?;
        let _shared = handle.node.share();
        let _end = handle.node.keep_end();
        self.resize(&*writer, &handle.node, size)
    }

    /// Take the allocation size that a program expects for a file.
    ///
    /// The filesystem allocates space itself, so a larger value is only a hint.
    /// A smaller value cuts the file, as Windows documents it.
    pub(crate) fn set_allocation_size(
        &self,
        handle: &FileHandle,
        size: u64,
    ) -> OperationResult<()> {
        self.writer()?;
        let _shared = handle.node.share();
        let _end = handle.node.keep_end();
        if size < self.size(&handle.node)? {
            self.resize(&*self.change()?, &handle.node, size)?;
        }
        Ok(())
    }

    pub(crate) fn set_attributes(
        &self,
        handle: &FileHandle,
        attributes: FileAttributes,
    ) -> OperationResult<()> {
        self.writer()?;
        if attributes.is_empty() {
            // Windows sends zero to keep the attributes.
            return Ok(());
        }
        // The change depends on the attributes that another program can change.
        let _alone = handle.node.alone();
        let current = self.refreshed(&handle.node);
        self.set_metadata(&handle.node, &attribute_change(attributes, &current))
    }

    pub(crate) fn set_times(
        &self,
        handle: &FileHandle,
        change: &MetadataChange,
    ) -> OperationResult<()> {
        self.writer()?;
        if *change == MetadataChange::default() {
            return Ok(());
        }
        // On a Windows host, the close of a file that was written sets its time again.
        // So close it before the change.
        let _alone = handle.node.alone();
        handle.node.close();
        self.set_metadata(&handle.node, change)
    }

    /// Changes the attributes of a node that the caller has alone.
    fn set_metadata(&self, node: &Node, change: &MetadataChange) -> OperationResult<()> {
        let Some(path) = node.path() else {
            return Ok(());
        };
        if *change == MetadataChange::default() {
            return Ok(());
        }
        self.change()?
            .set_metadata(self.split(&path).0, change)
            .map_err(failed("change the attributes", &path))?;
        self.refreshed(node);
        Ok(())
    }

    /// Check that the object of a handle can be removed.
    ///
    /// Windows asks this first and removes the object when the last handle
    /// closes. It gets no answer then.
    pub(crate) fn check_remove(&self, handle: &FileHandle) -> OperationResult<()> {
        self.writer()?;
        let _shared = handle.node.share();
        let metadata = self.refreshed(&handle.node);
        let path = handle.node.lock().path.clone();
        self.check_removal(&path, &metadata)
    }

    /// Store some parts of the security descriptor of a file.
    pub(crate) fn set_security(
        &self,
        handle: &FileHandle,
        parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        self.writer()?;
        if !self.has(VolumeFeatures::SECURITY_DESCRIPTORS) {
            return Err(NtStatus::NOT_SUPPORTED);
        }
        let change = security::change(descriptor, parts).ok_or(NtStatus::INVALID_PARAMETER)?;
        let _shared = handle.node.share();
        let path = handle.node.path();
        let path = path.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let file = self.split(&path).0;
        self.change()?
            .set_security_descriptor(FileRef::Path(file), &change)
            .map_err(failed("change the security descriptor", file))
    }

    /// Remove the object of a handle.
    pub(crate) fn remove(&self, handle: &FileHandle) -> OperationResult<()> {
        let writer = self.change()?;
        let node = &handle.node;
        let Some((_name, path)) = self.change_path(node, None) else {
            return Ok(());
        };
        let is_stream = self.split(&path).1.is_some();
        let streams = if is_stream {
            Vec::new()
        } else {
            self.open_streams(&path)
        };
        let nodes = streams.iter().map(|below| &below.node);
        let _alone = closed(nodes.chain([node]));
        let is_dir = node.lock().metadata.is_dir;
        match self.split(&path) {
            (file, Some(name)) => writer.remove_stream(FileRef::Path(file), name),
            (file, None) if is_dir => writer.remove_directory(file),
            (file, None) => writer.remove_file(file),
        }
        .map_err(failed("remove", &path))?;
        self.forget_streams(&streams);
        self.nodes().remove(&path);
        node.lock().removed = true;
        Ok(())
    }

    /// Move the object of a handle to `to`.
    pub(crate) fn rename(
        &self,
        handle: &FileHandle,
        to: &str,
        replace: bool,
    ) -> OperationResult<()> {
        let writer = self.change()?;
        let (_names, from) = self
            .change_path(&handle.node, Some(to))
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        if *from == *to {
            return Ok(());
        }
        if from.is_empty() || to.is_empty() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        if self.split(&from).1.is_some() || self.split(to).1.is_some() {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        // A new spelling of the same name does not replace anything.
        let can_replace = rest_below(&from, to) != Some("");
        let replaced = if can_replace {
            self.check_replace(to, replace)?;
            self.nodes().get(to)
        } else {
            None
        };
        if let Some(node) = &replaced
            && node.lock().users > 0
        {
            return Err(NtStatus::ACCESS_DENIED);
        }

        // No other request has a node of these names and waits for another node, so the
        // order of the nodes does not matter.
        let moved = self.nodes().at_or_below(&from);
        let lost = if can_replace {
            self.open_streams(to)
        } else {
            Vec::new()
        };
        let lost_nodes = || lost.iter().map(|below| &below.node).chain(&replaced);
        let nodes = moved.iter().map(|below| &below.node).chain(lost_nodes());
        let _alone: Vec<_> = nodes.map(|node| node.alone()).collect();
        // A Windows host does not rename a directory with open files in it.
        // They open again at the new path when a program uses them.
        let below = moved.iter().filter(|below| !below.rest.is_empty());
        for node in below.map(|below| &below.node).chain(lost_nodes()) {
            node.close();
        }

        writer
            .rename(&from, to, replace)
            .map_err(failed_to_make("rename", &from))?;

        // On a filesystem that knows case, another spelling is another file, and it
        // is still there.
        let moved: Vec<_> = moved
            .iter()
            .filter(|below| below.exact || !self.fs.exists(&below.path))
            .collect();
        self.forget_streams(&lost);
        let mut nodes = self.nodes();
        if let Some(node) = &replaced {
            node.lock().removed = true;
            nodes.remove(to);
        }
        for below in moved {
            let path = format!("{to}{}", below.rest).into();
            nodes.move_node(&below.path, path, &below.node);
        }
        Ok(())
    }

    /// Forget a handle that is about to be dropped.
    pub(crate) fn release(&self, handle: &FileHandle) {
        if self.writable {
            self.nodes().release(&handle.node);
        }
    }
}

impl DokanFs {
    /// Check that `request` can open an object that exists.
    fn check_existing(
        &self,
        path: &str,
        metadata: &FsMetadata,
        request: &CreateRequest,
    ) -> OperationResult<()> {
        if request.disposition == CreateDisposition::Create {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }
        if metadata.is_dir {
            if request.options.contains(CreateOptions::NON_DIRECTORY_FILE) {
                return Err(NtStatus::FILE_IS_A_DIRECTORY);
            }
            if request.disposition.replaces_existing() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        } else {
            if request.options.contains(CreateOptions::DIRECTORY_FILE) {
                return Err(NtStatus::NOT_A_DIRECTORY);
            }
            if metadata.readonly && request.changes_existing() {
                return Err(NtStatus::ACCESS_DENIED);
            }
            // A program must know that it replaces a hidden or system file.
            let has = |flag| request.attributes.contains(flag);
            if request.disposition.replaces_existing()
                && (metadata.hidden && !has(FileAttributes::HIDDEN)
                    || metadata.system && !has(FileAttributes::SYSTEM))
            {
                return Err(NtStatus::ACCESS_DENIED);
            }
        }
        if request.options.contains(CreateOptions::DELETE_ON_CLOSE) {
            self.check_removal(path, metadata)?;
        }
        Ok(())
    }

    fn check_removal(&self, path: &str, metadata: &FsMetadata) -> OperationResult<()> {
        if path.is_empty() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        if metadata.readonly {
            return Err(NtStatus::CANNOT_DELETE);
        }
        if metadata.is_dir && !self.is_empty(path).map_err(failed("list", path))? {
            return Err(NtStatus::DIRECTORY_NOT_EMPTY);
        }
        Ok(())
    }

    /// Check that a rename can take the name `to`.
    ///
    /// Windows replaces neither a directory nor a read-only file.
    fn check_replace(&self, to: &str, replace: bool) -> OperationResult<()> {
        match self.fs.metadata(to) {
            Ok(_) if !replace => Err(NtStatus::OBJECT_NAME_COLLISION),
            Ok(metadata) if metadata.is_dir || metadata.readonly => Err(NtStatus::ACCESS_DENIED),
            Ok(_) | Err(FsError::NotFound(_)) => Ok(()),
            Err(error) => Err(failed("open", to)(error)),
        }
    }

    /// Returns the shared target of a file, opened for writes. The caller shares the node.
    fn writable_target(
        &self,
        writer: &dyn WritableFilesystem,
        node: &Node,
    ) -> OperationResult<Arc<OpenedTarget>> {
        {
            let state = node.lock();
            if let Some(target) = &state.target
                && state.writable
            {
                return Ok(Arc::clone(target));
            }
        }
        let path = node.path().ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let file = self.open_writable(writer, &path);
        let file = file.map_err(failed("open", &path))?;
        // Another request can open it at the same time.
        Ok(node.keep_writable(Arc::new(OpenedTarget::File(file))))
    }

    /// Writes to a file. The caller keeps or shares its end.
    fn write_at(
        &self,
        writer: &dyn WritableFilesystem,
        node: &Node,
        offset: u64,
        data: &[u8],
    ) -> OperationResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let target = self.writable_target(writer, node)?;
        let file = opened_file(&target)?;
        write_all(writer, file, offset, data).map_err(failed("write", file.path()))
    }

    /// Changes the size of a file. The caller keeps its end.
    fn resize(
        &self,
        writer: &dyn WritableFilesystem,
        node: &Node,
        size: u64,
    ) -> OperationResult<()> {
        let target = self.writable_target(writer, node)?;
        let file = opened_file(&target)?;
        writer
            .set_open_file_size(file, size)
            .map_err(failed("resize", file.path()))
    }
}

/// Waits until no request uses the nodes, and closes them. The caller has their paths
/// alone, so the order of the nodes does not matter.
fn closed<'n>(nodes: impl IntoIterator<Item = &'n Arc<Node>>) -> Vec<RwLockWriteGuard<'n, ()>> {
    let close = |node: &'n Arc<Node>| {
        let alone = node.alone();
        node.close();
        alone
    };
    nodes.into_iter().map(close).collect()
}

/// Set the attributes of a new or overwritten object.
///
/// The object is there already, so a failure does not fail the request.
fn set_new_attributes(
    fs: &dyn WritableFilesystem,
    path: &str,
    attributes: FileAttributes,
    current: &FsMetadata,
) {
    let change = attribute_change(attributes, current);
    if change != MetadataChange::default()
        && let Err(error) = fs.set_metadata(path, &change)
    {
        warn!(%path, %error, "could not set the attributes of a new file");
    }
}

fn opened_file(target: &OpenedTarget) -> OperationResult<&OpenedFile> {
    match target {
        OpenedTarget::File(file) => Ok(file),
        OpenedTarget::Directory(_) => Err(NtStatus::FILE_IS_A_DIRECTORY),
    }
}

#[cfg(test)]
mod tests;
