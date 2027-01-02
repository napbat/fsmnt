//! Changes to a mounted volume.

use std::sync::Arc;

use dokan::{
    AccessRights, CreateDisposition, CreateOptions, CreatedFile, FileAttributes, NtStatus,
    OperationResult,
};
use fsmnt_vfs::{
    FsError, FsMetadata, MetadataChange, OpenedFile, OpenedTarget, TargetFilesystem,
    WritableFilesystem, filter_entries,
};
use tracing::warn;

use super::{DokanFs, FileHandle, Node, NodeState, entry_kind, refreshed};
use crate::dokan::convert::attribute_change;
use crate::dokan::status::{failed, failed_to_make, status};
use crate::volume::{Changing, advance, write_all};

/// The rights that let a handle change the content of a file.
const WRITE_ACCESS: AccessRights = AccessRights::WRITE_DATA
    .union(AccessRights::APPEND_DATA)
    .union(AccessRights::GENERIC_WRITE)
    .union(AccessRights::GENERIC_ALL);

/// The parts of a create or open request that a volume uses.
#[derive(Clone, Copy)]
pub(crate) struct CreateRequest {
    pub(crate) access: AccessRights,
    pub(crate) attributes: FileAttributes,
    pub(crate) disposition: CreateDisposition,
    pub(crate) options: CreateOptions,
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
        // Most requests open an object to read it, or look for a file that is not
        // there. They do not stop the other requests.
        if !request.changes_existing() {
            let fs = self.fs.read();
            match existing(&*fs, &path)? {
                Some(metadata) => {
                    check_existing(&*fs, &path, &metadata, request)?;
                    return Ok(self.register(path, metadata, None, false));
                }
                None if !request.disposition.creates_missing() => {
                    return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                }
                None => {}
            }
        }

        let mut fs = self.change()?;
        let existing = existing(&**fs, &path)?;
        let created = existing.is_none();
        let (metadata, file) = match existing {
            Some(metadata) => {
                check_existing(&**fs, &path, &metadata, request)?;
                open_existing(&mut fs, &path, metadata, request)
            }
            None => create_new(&mut fs, &path, request),
        }?;
        Ok(self.register(path, metadata, file, created))
    }

    /// Makes a handle for an object. The caller holds the filesystem, so the object
    /// does not change.
    fn register(
        &self,
        path: Box<str>,
        metadata: FsMetadata,
        file: Option<OpenedFile>,
        created: bool,
    ) -> CreatedFile<FileHandle> {
        let is_dir = metadata.is_dir;
        let mut nodes = self.nodes();
        let node = nodes.get(&path).unwrap_or_else(|| {
            let node = Node::new(path.clone(), metadata.clone(), None);
            nodes.insert(path, &node);
            node
        });
        let mut state = node.lock();
        state.metadata = metadata;
        if let Some(file) = file
            && !state.writable
        {
            state.target = Some(Arc::new(OpenedTarget::File(file)));
            state.writable = true;
        }
        drop(state);
        // Until the handle counts as a user, `release` must not see the node.
        let context = FileHandle::new(node);
        drop(nodes);
        CreatedFile {
            context,
            kind: entry_kind(is_dir),
            is_new: created,
        }
    }

    /// Returns the filesystem for a change, when no other request uses it.
    fn change(&self) -> OperationResult<Changing<'_>> {
        self.fs.change().map_err(|error| status(&error))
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
        self.check_writable()?;
        let mut fs = self.change()?;
        if offset.is_none() || paging {
            refreshed(&**fs, &handle.node);
        }
        let mut node = handle.node.lock();
        let size = node.metadata.size;
        let offset = offset.unwrap_or(size);
        let data = if paging {
            let limit = usize::try_from(size.saturating_sub(offset)).unwrap_or(usize::MAX);
            &data[..data.len().min(limit)]
        } else {
            data
        };
        if data.is_empty() {
            return Ok(0);
        }

        let target = writable_target(&mut fs, &mut node)?;
        let file = opened_file(&target)?;
        let written = write_all(writer(&mut fs)?, file, offset, data)
            .map_err(failed("write", file.path()))?;
        let end = advance(offset, written).map_err(|error| status(&error))?;
        node.metadata.size = size.max(end);
        Ok(written)
    }

    /// Make the written data of a file durable.
    pub(crate) fn flush(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        // Without a write through this node, the other requests can go on.
        if !handle.node.lock().writable {
            return Ok(());
        }
        let mut fs = self.change()?;
        let node = handle.node.lock();
        match node.target.as_deref() {
            Some(OpenedTarget::File(file)) if node.writable => writer(&mut fs)?
                .sync_open_file(file)
                .map_err(failed("flush", file.path())),
            // A change closed the file in between, and that stored the writes.
            _ => Ok(()),
        }
    }

    /// Cut a file to `size` bytes, or extend it.
    pub(crate) fn set_size(&self, handle: &FileHandle, size: u64) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.change()?;
        let mut node = handle.node.lock();
        let target = writable_target(&mut fs, &mut node)?;
        let file = opened_file(&target)?;
        writer(&mut fs)?
            .set_open_file_size(file, size)
            .map_err(failed("resize", file.path()))?;
        node.metadata.size = size;
        Ok(())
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
        self.check_writable()?;
        if size < self.file_info(handle).size {
            self.set_size(handle, size)?;
        }
        Ok(())
    }

    pub(crate) fn set_attributes(
        &self,
        handle: &FileHandle,
        attributes: FileAttributes,
    ) -> OperationResult<()> {
        self.check_writable()?;
        if attributes.is_empty() {
            // Windows sends zero to keep the attributes.
            return Ok(());
        }
        let mut fs = self.change()?;
        let current = refreshed(&**fs, &handle.node);
        let change = attribute_change(attributes, &current);
        set_metadata(&mut fs, &handle.node, &change)
    }

    pub(crate) fn set_times(
        &self,
        handle: &FileHandle,
        change: &MetadataChange,
    ) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.change()?;
        if *change != MetadataChange::default() {
            let mut node = handle.node.lock();
            if !node.removed {
                // On a Windows host, the close of a file that was written sets its
                // time again. So close it before the change.
                node.target = None;
                node.writable = false;
            }
        }
        set_metadata(&mut fs, &handle.node, change)
    }

    /// Check that the object of a handle can be removed.
    ///
    /// Windows asks this first and removes the object when the last handle
    /// closes. It gets no answer then.
    pub(crate) fn check_remove(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        let fs = self.fs.read();
        let metadata = refreshed(&*fs, &handle.node);
        let path = handle.node.lock().path.clone();
        check_remove(&*fs, &path, &metadata)
    }

    /// Remove the object of a handle.
    pub(crate) fn remove(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.change()?;
        let (path, is_dir) = {
            let mut node = handle.node.lock();
            if node.removed {
                return Ok(());
            }
            node.target = None;
            node.writable = false;
            (node.path.clone(), node.metadata.is_dir)
        };
        let writer = writer(&mut fs)?;
        if is_dir {
            writer.remove_directory(&path)
        } else {
            writer.remove_file(&path)
        }
        .map_err(failed("remove", &path))?;
        self.nodes().remove(&path);
        handle.node.lock().removed = true;
        Ok(())
    }

    /// Move the object of a handle to `to`.
    pub(crate) fn rename(
        &self,
        handle: &FileHandle,
        to: &str,
        replace: bool,
    ) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.change()?;
        let (from, removed) = {
            let node = handle.node.lock();
            (node.path.clone(), node.removed)
        };
        if removed {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        if *from == *to {
            return Ok(());
        }
        if from.is_empty() || to.is_empty() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        // A new spelling of the same name does not replace anything.
        let replaced = if from.eq_ignore_ascii_case(to) {
            None
        } else {
            check_replace(&**fs, to, replace)?;
            self.nodes().get(to)
        };
        if let Some(node) = &replaced {
            let mut node = node.lock();
            if node.users > 0 {
                return Err(NtStatus::ACCESS_DENIED);
            }
            node.target = None;
            node.writable = false;
        }

        // A Windows host does not rename a directory with open files in it.
        // They open again at the new path when a program uses them.
        let moved = self.nodes().at_or_below(&from);
        for below in moved.iter().filter(|below| !below.rest.is_empty()) {
            let mut node = below.node.lock();
            node.target = None;
            node.writable = false;
        }

        writer(&mut fs)?
            .rename(&from, to, replace)
            .map_err(failed_to_make("rename", &from))?;

        // On a filesystem that knows case, another spelling is another file, and it
        // is still there.
        let moved = moved
            .into_iter()
            .filter(|below| below.exact || !fs.exists(&below.path));
        let moved: Vec<_> = moved.collect();
        let mut nodes = self.nodes();
        if let Some(node) = replaced {
            node.lock().removed = true;
            nodes.remove(to);
        }
        for below in moved {
            let path: Box<str> = format!("{to}{}", below.rest).into();
            nodes.remove(&below.path);
            nodes.insert(path.clone(), &below.node);
            below.node.lock().path.clone_from(&path);
            // The last handle can have closed in between.
            nodes.release(&path, &below.node);
        }
        Ok(())
    }

    /// Forget a handle that is about to be dropped.
    pub(crate) fn release(&self, handle: &FileHandle) {
        if self.writable {
            let mut nodes = self.nodes();
            let path = handle.node.lock().path.clone();
            nodes.release(&path, &handle.node);
        }
    }

    fn check_writable(&self) -> OperationResult<()> {
        if self.writable {
            Ok(())
        } else {
            Err(NtStatus::ACCESS_DENIED)
        }
    }
}

fn writer<'a>(fs: &'a mut Changing<'_>) -> OperationResult<&'a mut dyn WritableFilesystem> {
    crate::volume::writer(&mut ***fs).map_err(|error| status(&error))
}

/// Returns the metadata of `path`, or `None` if nothing is there.
fn existing(fs: &dyn TargetFilesystem, path: &str) -> OperationResult<Option<FsMetadata>> {
    match fs.metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(FsError::NotFound(_)) => Ok(None),
        Err(error) => Err(failed("open", path)(error)),
    }
}

/// Check that `request` can open an object that exists.
fn check_existing(
    fs: &dyn TargetFilesystem,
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
        check_remove(fs, path, metadata)?;
    }
    Ok(())
}

/// Open an object, and return a handle for writes if `request` needs one.
fn open_existing(
    fs: &mut Changing<'_>,
    path: &str,
    metadata: FsMetadata,
    request: &CreateRequest,
) -> OperationResult<(FsMetadata, Option<OpenedFile>)> {
    if metadata.is_dir || !request.changes_existing() {
        return Ok((metadata, None));
    }
    let writer = writer(fs)?;
    let file = writer.open_writable(path).map_err(failed("open", path))?;
    if !request.disposition.replaces_existing() {
        return Ok((metadata, Some(file)));
    }
    writer
        .set_open_file_size(&file, 0)
        .map_err(failed("resize", path))?;
    set_new_attributes(writer, path, request.attributes, &metadata);
    let metadata = fs.metadata(path).map_err(failed("open", path))?;
    Ok((metadata, Some(file)))
}

/// Create the object that `request` names.
fn create_new(
    fs: &mut Changing<'_>,
    path: &str,
    request: &CreateRequest,
) -> OperationResult<(FsMetadata, Option<OpenedFile>)> {
    if !request.disposition.creates_missing() {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    let failed_to_create = failed_to_make("create", path);
    let directory = request.options.contains(CreateOptions::DIRECTORY_FILE);
    if directory && request.disposition.replaces_existing() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let writer = writer(fs)?;
    let file = if directory {
        writer.create_directory(path).map_err(failed_to_create)?;
        None
    } else {
        Some(writer.create_file(path).map_err(failed_to_create)?)
    };
    set_new_attributes(writer, path, request.attributes, &FsMetadata::default());
    let metadata = fs.metadata(path).map_err(failed("open", path))?;
    Ok((metadata, file))
}

/// Set the attributes of a new or overwritten object.
///
/// The object is there already, so a failure does not fail the request.
fn set_new_attributes(
    fs: &mut dyn WritableFilesystem,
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

fn check_remove(
    fs: &dyn TargetFilesystem,
    path: &str,
    metadata: &FsMetadata,
) -> OperationResult<()> {
    if path.is_empty() {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if metadata.readonly {
        return Err(NtStatus::CANNOT_DELETE);
    }
    if metadata.is_dir {
        let entries = fs.read_dir(path).map_err(failed("list", path))?;
        if filter_entries(&entries).next().is_some() {
            return Err(NtStatus::DIRECTORY_NOT_EMPTY);
        }
    }
    Ok(())
}

/// Check that a rename can take the name `to`.
///
/// Windows replaces neither a directory nor a read-only file.
fn check_replace(fs: &dyn TargetFilesystem, to: &str, replace: bool) -> OperationResult<()> {
    match fs.metadata(to) {
        Ok(_) if !replace => Err(NtStatus::OBJECT_NAME_COLLISION),
        Ok(metadata) if metadata.is_dir || metadata.readonly => Err(NtStatus::ACCESS_DENIED),
        Ok(_) | Err(FsError::NotFound(_)) => Ok(()),
        Err(error) => Err(failed("open", to)(error)),
    }
}

fn set_metadata(
    fs: &mut Changing<'_>,
    node: &Node,
    change: &MetadataChange,
) -> OperationResult<()> {
    let (path, is_removed) = {
        let node = node.lock();
        (node.path.clone(), node.removed)
    };
    if *change == MetadataChange::default() || is_removed {
        return Ok(());
    }
    writer(fs)?
        .set_metadata(&path, change)
        .map_err(failed("change the attributes", &path))?;
    refreshed(&***fs, node);
    Ok(())
}

/// Return the shared target of a file, opened for writes.
fn writable_target(
    fs: &mut Changing<'_>,
    node: &mut NodeState,
) -> OperationResult<Arc<OpenedTarget>> {
    if let Some(target) = &node.target
        && node.writable
    {
        return Ok(Arc::clone(target));
    }
    if node.removed {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    let file = writer(fs)?
        .open_writable(&node.path)
        .map_err(failed("open", &node.path))?;
    let target = Arc::new(OpenedTarget::File(file));
    node.target = Some(Arc::clone(&target));
    node.writable = true;
    Ok(target)
}

fn opened_file(target: &OpenedTarget) -> OperationResult<&OpenedFile> {
    match target {
        OpenedTarget::File(file) => Ok(file),
        OpenedTarget::Directory(_) => Err(NtStatus::FILE_IS_A_DIRECTORY),
    }
}

#[cfg(test)]
mod tests;
