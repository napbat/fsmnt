//! The Dokan protocol side of a mounted volume.

use dokan::{
    CreateFileRequest, CreatedFile, DirectoryFiller, DiskSpace, FileAttributes, FileInfo,
    FileSystemHandler, FileTimeOperation, FileTimes, FindData, FindStreamData, NtStatus, OpenFile,
    OperationInfo, OperationResult, ReadBuffer, SecurityInformation, StreamFiller, VolumeInfo,
    WritePosition,
};
use tracing::{trace, warn};
use widestring::U16CStr;

use super::convert::{meta_to_file_info, time_change, to_internal_path};
use super::node::FileHandle;
use super::security;
use super::volume::{CreateRequest, DokanFs};

impl FileSystemHandler for DokanFs {
    type Context = FileHandle;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Self::Context>> {
        let path = self.normalized(to_internal_path(request.path))?;
        trace!(%path, disposition = ?request.disposition, "create or open");
        self.create(
            path,
            &CreateRequest {
                access: request.desired_access,
                attributes: request.file_attributes,
                disposition: request.disposition,
                options: request.options,
                security: request
                    .security
                    .security_descriptor()
                    .filter(|_| request.disposition.creates_missing())
                    .and_then(security::of_request),
            },
        )
    }

    fn cleanup(&self, file: &OpenFile<'_, FileHandle>) {
        let context = file.context();
        context.closed_by_program();
        if file.info().delete_pending()
            && let Err(status) = self.remove(context)
        {
            let path = &context.node.lock().path;
            warn!(%path, %status, "could not remove a file after its last handle closed");
        }
    }

    fn close_file(&self, file: &OpenFile<'_, FileHandle>) {
        self.release(file.context());
    }

    fn read_file(
        &self,
        file: &OpenFile<'_, FileHandle>,
        offset: u64,
        buffer: &mut ReadBuffer<'_>,
    ) -> OperationResult<()> {
        trace!(path = %file.path().display(), offset, len = buffer.capacity(), "read");
        buffer.fill_with(|bytes| self.read(file.context(), offset, bytes))?;
        Ok(())
    }

    fn write_file(
        &self,
        file: &OpenFile<'_, FileHandle>,
        position: WritePosition,
        data: &[u8],
    ) -> OperationResult<usize> {
        trace!(path = %file.path().display(), ?position, len = data.len(), "write");
        let offset = match position {
            WritePosition::At(offset) => Some(offset),
            WritePosition::End => None,
        };
        self.write(file.context(), offset, data, file.info().is_paging_io())
    }

    fn flush_file_buffers(&self, file: &OpenFile<'_, FileHandle>) -> OperationResult<()> {
        self.flush(file.context())
    }

    fn file_information(&self, file: &OpenFile<'_, FileHandle>) -> OperationResult<FileInfo> {
        trace!(path = %file.path().display(), "file information");
        Ok(self.file_info(file.context()))
    }

    fn find_files(
        &self,
        file: &OpenFile<'_, FileHandle>,
        filler: &mut DirectoryFiller<'_>,
    ) -> OperationResult<()> {
        trace!(path = %file.path().display(), "list directory");
        self.list(file.context(), |name, metadata| {
            let info = meta_to_file_info(metadata, self.writable);
            if let Err(error) = filler.push(&FindData::new(name, &info)) {
                warn!(%name, %error, "could not return a directory entry");
            }
            !filler.is_full()
        })
    }

    fn set_file_attributes(
        &self,
        file: &OpenFile<'_, FileHandle>,
        file_attributes: FileAttributes,
    ) -> OperationResult<()> {
        self.set_attributes(file.context(), file_attributes)
    }

    fn set_file_time(
        &self,
        file: &OpenFile<'_, FileHandle>,
        times: &FileTimes<FileTimeOperation>,
    ) -> OperationResult<()> {
        let change = time_change(times)?;
        self.set_times(file.context(), &change)
    }

    fn check_delete(&self, file: &OpenFile<'_, FileHandle>) -> OperationResult<()> {
        self.check_remove(file.context())
    }

    fn move_file(
        &self,
        file: &OpenFile<'_, FileHandle>,
        new_path: &U16CStr,
        replace_if_existing: bool,
    ) -> OperationResult<()> {
        trace!(
            path = %file.path().display(),
            new_path = %new_path.display(),
            replace_if_existing,
            "rename"
        );
        // A name with a colon at the start is a stream of the same file.
        if new_path.as_slice().first() == Some(&u16::from(b':')) {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        let new_path = self.normalized(to_internal_path(new_path))?;
        self.rename(file.context(), &new_path, replace_if_existing)
    }

    fn set_end_of_file(&self, file: &OpenFile<'_, FileHandle>, size: u64) -> OperationResult<()> {
        self.set_size(file.context(), size)
    }

    fn set_allocation_size(
        &self,
        file: &OpenFile<'_, FileHandle>,
        size: u64,
    ) -> OperationResult<()> {
        self.set_allocation_size(file.context(), size)
    }

    fn disk_space(&self, _info: &OperationInfo<'_>) -> OperationResult<DiskSpace> {
        Ok(DokanFs::disk_space(self))
    }

    fn volume_information(&self, _info: &OperationInfo<'_>) -> OperationResult<VolumeInfo<'_>> {
        Ok(VolumeInfo {
            name: self.volume_name.as_ref().into(),
            serial_number: 0,
            max_component_length: self.name_length,
            features: self.features(),
            fs_name: self.filesystem_name.as_ref().into(),
        })
    }

    fn file_security(
        &self,
        file: &OpenFile<'_, FileHandle>,
        parts: SecurityInformation,
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        let descriptor = self.security(file.context(), parts)?;
        if let Some(buffer) = buffer.get_mut(..descriptor.len()) {
            buffer.copy_from_slice(&descriptor);
        }
        Ok(descriptor.len())
    }

    fn set_file_security(
        &self,
        file: &OpenFile<'_, FileHandle>,
        parts: SecurityInformation,
        descriptor: &[u8],
    ) -> OperationResult<()> {
        self.set_security(file.context(), parts, descriptor)
    }

    fn find_streams(
        &self,
        file: &OpenFile<'_, FileHandle>,
        filler: &mut StreamFiller<'_>,
    ) -> OperationResult<()> {
        self.list_streams(file.context(), |name, size| {
            let name = name.into();
            if let Err(error) = filler.push(&FindStreamData { size, name }) {
                warn!(path = %file.path().display(), %error, "could not return a stream");
            }
            !filler.is_full()
        })
    }
}
