//! Changes to a mounted volume.

use std::io;

use dokan::status::{
    STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DIRECTORY_NOT_EMPTY,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_PARAMETER, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
};
use dokan::{
    AccessRights, CreateDisposition, CreateFileInfo, CreateOptions, FileAttributes, NtStatus,
    OperationResult,
};
use fsmnt_core::{
    FsError, FsMetadata, FsResult, MetadataChange, OpenedFile, OpenedTarget, WritableFilesystem,
    filter_entries,
};
use tracing::warn;

use super::{DokanFs, FileHandle, Filesystem, Node, NodeState, refresh, status};
use crate::dokan::convert::attribute_change;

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

    /// Whether the request replaces the content of an existing file.
    fn overwrites(&self) -> bool {
        matches!(
            self.disposition,
            CreateDisposition::Supersede
                | CreateDisposition::Overwrite
                | CreateDisposition::OverwriteIf
        )
    }
}

impl DokanFs {
    /// Create or open `path`, as `request` asks for.
    pub(crate) fn create(
        &self,
        path: Box<str>,
        request: &CreateRequest,
    ) -> OperationResult<CreateFileInfo<FileHandle>> {
        if !self.writable {
            // Reject any open that implies writing or deletion.
            if request.overwrites()
                || request.disposition == CreateDisposition::Create
                || request.options.contains(CreateOptions::DELETE_ON_CLOSE)
            {
                return Err(STATUS_ACCESS_DENIED);
            }
            return self.open_path(path);
        }

        self.create_writable(path, request).map_err(|error| {
            // After ACCESS_DENIED for a request with this right, the Dokan
            // library opens the parent and uses that handle for the file. A
            // rename or delete would then hit the parent. Programs see the same
            // Win32 error for both values.
            if error == STATUS_ACCESS_DENIED && request.access.contains(AccessRights::DELETE) {
                STATUS_CANNOT_DELETE
            } else {
                error
            }
        })
    }

    fn create_writable(
        &self,
        path: Box<str>,
        request: &CreateRequest,
    ) -> OperationResult<CreateFileInfo<FileHandle>> {
        let mut fs = self.fs();
        let existing = match fs.metadata(&path) {
            Ok(metadata) => Some(metadata),
            Err(FsError::NotFound(_)) => None,
            Err(error) => return Err(super::open_error_status(&path, &error)),
        };
        let created = existing.is_none();
        let (metadata, file) = match existing {
            Some(metadata) => {
                check_existing(&mut fs, &path, &metadata, request)?;
                open_existing(&mut fs, &path, metadata, request)
            }
            None => create_new(&mut fs, &path, request),
        }?;

        let mut nodes = self.nodes();
        let node = nodes.get(&path).unwrap_or_else(|| {
            let node = Node::new(path.clone(), metadata.clone(), None);
            nodes.insert(path, &node);
            node
        });
        drop(nodes);
        let is_dir = metadata.is_dir;
        let mut state = node.lock();
        state.metadata = metadata;
        if let Some(file) = file
            && !state.writable
        {
            state.target = Some(OpenedTarget::File(file));
            state.writable = true;
        }
        drop(state);
        Ok(CreateFileInfo {
            context: FileHandle::new(node),
            is_dir,
            new_file_created: created,
        })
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
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        if offset.is_none() || paging {
            refresh(&mut fs, &mut node);
        }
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

        let file = writable_file(&mut fs, &mut node)?;
        let written = write_all(writer(&mut fs)?, file, offset, data).map_err(|error| {
            warn!(path = file.path(), offset, %error, "failed to write to the mounted volume");
            status(&error)
        })?;
        let end = u64::try_from(written)
            .ok()
            .and_then(|written| offset.checked_add(written))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        node.metadata.size = size.max(end);
        Ok(written)
    }

    /// Make the written data of a file durable.
    pub(crate) fn flush(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        let writable = node.writable;
        match &mut node.target {
            Some(OpenedTarget::File(file)) if writable => writer(&mut fs)?
                .sync_open_file(file)
                .map_err(|error| status(&error)),
            // Nothing was written through this node.
            _ => Ok(()),
        }
    }

    /// Cut a file to `size` bytes, or extend it.
    pub(crate) fn set_size(&self, handle: &FileHandle, size: u64) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        let file = writable_file(&mut fs, &mut node)?;
        writer(&mut fs)?
            .set_open_file_size(file, size)
            .map_err(|error| status(&error))?;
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
        if size < self.file_info(handle).file_size {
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
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        refresh(&mut fs, &mut node);
        let change = attribute_change(attributes, &node.metadata);
        set_metadata(&mut fs, &mut node, &change)
    }

    pub(crate) fn set_times(
        &self,
        handle: &FileHandle,
        change: &MetadataChange,
    ) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        if *change != MetadataChange::default() && !node.removed {
            // On a Windows host, the close of a file that was written sets its
            // time again. So close it before the change.
            node.target = None;
            node.writable = false;
        }
        set_metadata(&mut fs, &mut node, change)
    }

    /// Check that the object of a handle can be removed.
    ///
    /// Windows asks this first and removes the object when the last handle
    /// closes. It gets no answer then.
    pub(crate) fn check_remove(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.fs();
        let mut node = handle.node.lock();
        refresh(&mut fs, &mut node);
        check_remove(&mut fs, &node.path, &node.metadata)
    }

    /// Remove the object of a handle.
    pub(crate) fn remove(&self, handle: &FileHandle) -> OperationResult<()> {
        self.check_writable()?;
        let mut fs = self.fs();
        let mut nodes = self.nodes();
        let mut node = handle.node.lock();
        if node.removed {
            return Ok(());
        }
        node.target = None;
        node.writable = false;
        let fs = writer(&mut fs)?;
        if node.metadata.is_dir {
            fs.remove_directory(&node.path)
        } else {
            fs.remove_file(&node.path)
        }
        .map_err(|error| status(&error))?;
        node.removed = true;
        nodes.remove(&node.path);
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
        let mut fs = self.fs();
        let mut nodes = self.nodes();
        let (from, removed) = {
            let node = handle.node.lock();
            (node.path.clone(), node.removed)
        };
        if removed {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        if *from == *to {
            return Ok(());
        }
        if from.is_empty() || to.is_empty() {
            return Err(STATUS_ACCESS_DENIED);
        }
        // A new spelling of the same name does not replace anything.
        let replaced = if from.eq_ignore_ascii_case(to) {
            None
        } else {
            check_replace(&mut fs, to, replace)?;
            nodes.get(to)
        };
        if let Some(node) = &replaced {
            let mut node = node.lock();
            if node.users > 0 {
                return Err(STATUS_ACCESS_DENIED);
            }
            node.target = None;
            node.writable = false;
        }

        // A Windows host does not rename a directory with open files in it.
        // They open again at the new path when a program uses them.
        let moved = nodes.at_or_below(&from);
        for below in moved.iter().filter(|below| !below.rest.is_empty()) {
            let mut node = below.node.lock();
            node.target = None;
            node.writable = false;
        }

        writer(&mut fs)?
            .rename(&from, to, replace)
            .map_err(|error| match error {
                FsError::NotFound(_) => STATUS_OBJECT_PATH_NOT_FOUND,
                error => status(&error),
            })?;

        if let Some(node) = replaced {
            node.lock().removed = true;
            nodes.remove(to);
        }
        for below in moved {
            // On a filesystem that knows case, another spelling is another
            // file, and it is still there.
            if !below.exact && fs.exists(&below.path) {
                continue;
            }
            let path: Box<str> = format!("{to}{}", below.rest).into();
            nodes.remove(&below.path);
            nodes.insert(path.clone(), &below.node);
            below.node.lock().path = path;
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
            Err(STATUS_ACCESS_DENIED)
        }
    }
}

/// Return the write side. `MountConfig::check_access` ensured that it exists.
fn writer(fs: &mut Filesystem) -> OperationResult<&mut dyn WritableFilesystem> {
    fs.writer()
        .ok_or_else(|| status(&FsError::Unsupported("change this filesystem")))
}

/// Check that `request` can open an object that exists.
fn check_existing(
    fs: &mut Filesystem,
    path: &str,
    metadata: &FsMetadata,
    request: &CreateRequest,
) -> OperationResult<()> {
    if request.disposition == CreateDisposition::Create {
        return Err(STATUS_OBJECT_NAME_COLLISION);
    }
    if metadata.is_dir {
        if request.options.contains(CreateOptions::NON_DIRECTORY_FILE) {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if request.overwrites() {
            return Err(STATUS_INVALID_PARAMETER);
        }
    } else {
        if request.options.contains(CreateOptions::DIRECTORY_FILE) {
            return Err(STATUS_NOT_A_DIRECTORY);
        }
        if metadata.readonly && (request.writes() || request.overwrites()) {
            return Err(STATUS_ACCESS_DENIED);
        }
        // A program must know that it replaces a hidden or system file.
        let has = |flag| request.attributes.contains(flag);
        if request.overwrites()
            && (metadata.hidden && !has(FileAttributes::HIDDEN)
                || metadata.system && !has(FileAttributes::SYSTEM))
        {
            return Err(STATUS_ACCESS_DENIED);
        }
    }
    if request.options.contains(CreateOptions::DELETE_ON_CLOSE) {
        check_remove(fs, path, metadata)?;
    }
    Ok(())
}

/// Open an object, and return a handle for writes if `request` needs one.
fn open_existing(
    fs: &mut Filesystem,
    path: &str,
    metadata: FsMetadata,
    request: &CreateRequest,
) -> OperationResult<(FsMetadata, Option<OpenedFile>)> {
    if metadata.is_dir || !(request.writes() || request.overwrites()) {
        return Ok((metadata, None));
    }
    let writer = writer(fs)?;
    let mut file = writer.open_writable(path).map_err(|e| status(&e))?;
    if !request.overwrites() {
        return Ok((metadata, Some(file)));
    }
    writer
        .set_open_file_size(&mut file, 0)
        .map_err(|e| status(&e))?;
    set_new_attributes(writer, path, request.attributes, &metadata);
    let metadata = fs.metadata(path).map_err(|e| status(&e))?;
    Ok((metadata, Some(file)))
}

/// Create the object that `request` names.
fn create_new(
    fs: &mut Filesystem,
    path: &str,
    request: &CreateRequest,
) -> OperationResult<(FsMetadata, Option<OpenedFile>)> {
    if matches!(
        request.disposition,
        CreateDisposition::Open | CreateDisposition::Overwrite
    ) {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let failed = |error| match error {
        FsError::NotFound(_) => STATUS_OBJECT_PATH_NOT_FOUND,
        error => status(&error),
    };
    let directory = request.options.contains(CreateOptions::DIRECTORY_FILE);
    if directory && request.overwrites() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let writer = writer(fs)?;
    let file = if directory {
        writer.create_directory(path).map_err(failed)?;
        None
    } else {
        Some(writer.create_file(path).map_err(failed)?)
    };
    set_new_attributes(writer, path, request.attributes, &FsMetadata::default());
    let metadata = fs.metadata(path).map_err(|e| status(&e))?;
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

fn check_remove(fs: &mut Filesystem, path: &str, metadata: &FsMetadata) -> OperationResult<()> {
    if path.is_empty() {
        return Err(STATUS_ACCESS_DENIED);
    }
    if metadata.readonly {
        return Err(STATUS_CANNOT_DELETE);
    }
    if metadata.is_dir {
        let entries = fs.read_dir(path).map_err(|error| status(&error))?;
        if filter_entries(&entries).next().is_some() {
            return Err(STATUS_DIRECTORY_NOT_EMPTY);
        }
    }
    Ok(())
}

/// Check that a rename can take the name `to`.
///
/// Windows replaces neither a directory nor a read-only file.
fn check_replace(fs: &mut Filesystem, to: &str, replace: bool) -> OperationResult<()> {
    match fs.metadata(to) {
        Ok(_) if !replace => Err(STATUS_OBJECT_NAME_COLLISION),
        Ok(metadata) if metadata.is_dir || metadata.readonly => Err(STATUS_ACCESS_DENIED),
        Ok(_) | Err(FsError::NotFound(_)) => Ok(()),
        Err(error) => Err(status(&error)),
    }
}

fn set_metadata(
    fs: &mut Filesystem,
    node: &mut NodeState,
    change: &MetadataChange,
) -> OperationResult<()> {
    if *change == MetadataChange::default() || node.removed {
        return Ok(());
    }
    writer(fs)?
        .set_metadata(&node.path, change)
        .map_err(|error| status(&error))?;
    refresh(fs, node);
    Ok(())
}

/// Return the shared handle of a file, opened for writes.
fn writable_file<'node>(
    fs: &mut Filesystem,
    node: &'node mut NodeState,
) -> Result<&'node mut OpenedFile, NtStatus> {
    if !node.writable {
        if node.removed {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        let file = writer(fs)?
            .open_writable(&node.path)
            .map_err(|error| status(&error))?;
        node.target = Some(OpenedTarget::File(file));
        node.writable = true;
    }
    match &mut node.target {
        Some(OpenedTarget::File(file)) => Ok(file),
        _ => Err(STATUS_FILE_IS_A_DIRECTORY),
    }
}

/// Write all of `data`. The count is short only if an error follows the bytes
/// that it counts.
fn write_all(
    fs: &mut dyn WritableFilesystem,
    file: &mut OpenedFile,
    offset: u64,
    data: &[u8],
) -> FsResult<usize> {
    let mut written = 0;
    while written < data.len() {
        let rest = &data[written..];
        let position = u64::try_from(written)
            .ok()
            .and_then(|written| offset.checked_add(written))
            .ok_or_else(|| FsError::Io(io::ErrorKind::FileTooLarge.into()))?;
        let result = match fs.write_open_file(file, position, rest) {
            Ok(0) => Err(FsError::Io(io::ErrorKind::WriteZero.into())),
            Ok(count) if count > rest.len() => Err(FsError::Filesystem(format!(
                "the filesystem reported {count} bytes for a write of {}",
                rest.len()
            ))),
            result => result,
        };
        match result {
            Ok(count) => written += count,
            Err(error) if written == 0 => return Err(error),
            Err(error) => {
                warn!(path = file.path(), position, %error, "a write stopped early");
                break;
            }
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
