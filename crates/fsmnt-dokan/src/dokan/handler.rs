//! The Dokan protocol side of a mounted volume.

use dokan::{
    CreateFileRequest, CreatedFile, DirectoryFiller, DiskSpace, FileAttributes, FileInfo,
    FileSystemHandler, FileTimeOperation, FindData, NtStatus, OpenFile, OperationInfo,
    OperationResult, SecurityInformation, VolumeFeatures, VolumeInfo, WritePosition,
};
use fsmnt_core::to_system_time;
use tracing::{trace, warn};
use widestring::U16CStr;

use super::convert::{meta_to_attributes, time_change, to_internal_path};
use super::node::FileHandle;
use super::volume::{CreateRequest, DokanFs};

impl FileSystemHandler for DokanFs {
    type Context = FileHandle;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_>,
    ) -> OperationResult<CreatedFile<Self::Context>> {
        let path = to_internal_path(request.path);
        trace!(%path, disposition = ?request.disposition, "create or open");
        self.create(
            path,
            &CreateRequest {
                access: request.desired_access,
                attributes: request.file_attributes,
                disposition: request.disposition,
                options: request.options,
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
        buffer: &mut [u8],
    ) -> OperationResult<usize> {
        trace!(path = %file.path().display(), offset, len = buffer.len(), "read");
        self.read(file.context(), offset, buffer)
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
        self.list(file.context(), |entry| {
            let metadata = &entry.metadata;
            let data = FindData {
                attributes: meta_to_attributes(metadata, self.writable),
                creation_time: to_system_time(metadata.created),
                last_access_time: to_system_time(metadata.accessed),
                last_write_time: to_system_time(metadata.modified),
                file_size: metadata.size,
                file_name: entry.name.as_str().into(),
            };
            match filler.push(&data) {
                Ok(status) => !status.is_full(),
                Err(error) => {
                    warn!(name = %entry.name, %error, "could not return a directory entry");
                    true
                }
            }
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
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
    ) -> OperationResult<()> {
        let change = time_change(creation_time, last_access_time, last_write_time)?;
        self.set_times(file.context(), &change)
    }

    fn set_delete_pending(
        &self,
        file: &OpenFile<'_, FileHandle>,
        delete: bool,
    ) -> OperationResult<()> {
        if self.writable && !delete {
            return Ok(());
        }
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
        self.rename(
            file.context(),
            &to_internal_path(new_path),
            replace_if_existing,
        )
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
            max_component_length: 255,
            features: if self.writable {
                VolumeFeatures::CASE_PRESERVED_NAMES | VolumeFeatures::UNICODE_ON_DISK
            } else {
                VolumeFeatures::empty()
            },
            fs_name: self.filesystem_name.as_ref().into(),
        })
    }

    fn set_file_security(
        &self,
        _file: &OpenFile<'_, FileHandle>,
        _security_information: SecurityInformation,
        _security_descriptor: &[u8],
    ) -> OperationResult<()> {
        // The filesystem interface has no access control lists.
        Err(NtStatus::NOT_SUPPORTED)
    }
}
