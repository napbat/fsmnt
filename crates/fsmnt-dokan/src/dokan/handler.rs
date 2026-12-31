//! The Dokan protocol side of a mounted volume.

use dokan::status::{STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_INVALID, STATUS_UNSUCCESSFUL};
use dokan::{
    CreateFileInfo, CreateFileRequest, DirectoryFiller, DiskSpaceInfo, FileAttributes, FileInfo,
    FileSystemHandler, FileTimeOperation, FindData, OperationInfo, OperationResult,
    SecurityInformation, VolumeFeatures, VolumeInfo,
};
use fsmnt_core::to_system_time;
use tracing::{trace, warn};
use widestring::U16CStr;

use super::convert::{meta_to_attributes, time_change, to_internal_path};
use super::node::FileHandle;
use super::status::STATUS_NOT_SUPPORTED;
use super::volume::{CreateRequest, DokanFs};

/// Converts a size or an offset. Windows never sends a negative one.
fn unsigned(value: i64) -> OperationResult<u64> {
    u64::try_from(value).map_err(|_| STATUS_INVALID_PARAMETER)
}

impl FileSystemHandler for DokanFs {
    type Context = FileHandle;

    fn create_file(
        &self,
        request: &CreateFileRequest<'_, Self>,
    ) -> OperationResult<CreateFileInfo<Self::Context>> {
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

    fn cleanup(
        &self,
        _file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) {
        context.closed_by_program();
        if info.delete_pending()
            && let Err(status) = self.remove(context)
        {
            let path = &context.node.lock().path;
            warn!(%path, %status, "could not remove a file after its last handle closed");
        }
    }

    fn close_file(
        &self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) {
        self.release(context);
    }

    fn read_file(
        &self,
        file_name: &U16CStr,
        offset: u64,
        buffer: &mut [u8],
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<u32> {
        trace!(path = %file_name.display(), offset, len = buffer.len(), "read");
        let count = self.read(context, offset, buffer)?;
        u32::try_from(count).map_err(|_| STATUS_UNSUCCESSFUL)
    }

    fn write_file(
        &self,
        file_name: &U16CStr,
        offset: i64,
        buffer: &[u8],
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<u32> {
        trace!(path = %file_name.display(), offset, len = buffer.len(), "write");
        let offset = if info.write_to_eof() {
            None
        } else {
            Some(unsigned(offset)?)
        };
        let count = self.write(context, offset, buffer, info.paging_io())?;
        u32::try_from(count).map_err(|_| STATUS_UNSUCCESSFUL)
    }

    fn flush_file_buffers(
        &self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        self.flush(context)
    }

    fn get_file_information(
        &self,
        file_name: &U16CStr,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<FileInfo> {
        trace!(path = %file_name.display(), "file information");
        Ok(self.file_info(context))
    }

    fn find_files(
        &self,
        file_name: &U16CStr,
        filler: &mut DirectoryFiller<'_>,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        trace!(path = %file_name.display(), "list directory");
        self.list(context, |entry| {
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
        _file_name: &U16CStr,
        file_attributes: FileAttributes,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        self.set_attributes(context, file_attributes)
    }

    fn set_file_time(
        &self,
        _file_name: &U16CStr,
        creation_time: FileTimeOperation,
        last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        let change = time_change(creation_time, last_access_time, last_write_time)?;
        self.set_times(context, &change)
    }

    fn delete_file(
        &self,
        _file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        // Windows also calls this when a program withdraws the request.
        if self.writable && !info.delete_pending() {
            return Ok(());
        }
        self.check_remove(context)
    }

    fn delete_directory(
        &self,
        file_name: &U16CStr,
        info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        self.delete_file(file_name, info, context)
    }

    fn move_file(
        &self,
        file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_existing: bool,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        trace!(
            path = %file_name.display(),
            new_path = %new_file_name.display(),
            replace_if_existing,
            "rename"
        );
        // A name with a colon at the start is a stream of the same file.
        if new_file_name.as_slice().first() == Some(&u16::from(b':')) {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        self.rename(
            context,
            &to_internal_path(new_file_name),
            replace_if_existing,
        )
    }

    fn set_end_of_file(
        &self,
        _file_name: &U16CStr,
        offset: i64,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        self.set_size(context, unsigned(offset)?)
    }

    fn set_allocation_size(
        &self,
        _file_name: &U16CStr,
        alloc_size: i64,
        _info: &OperationInfo<'_, Self>,
        context: &Self::Context,
    ) -> OperationResult<()> {
        self.set_allocation_size(context, unsigned(alloc_size)?)
    }

    fn get_disk_free_space(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<DiskSpaceInfo> {
        Ok(self.disk_space())
    }

    fn get_volume_information(
        &self,
        _info: &OperationInfo<'_, Self>,
    ) -> OperationResult<VolumeInfo<'_>> {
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
        _file_name: &U16CStr,
        _security_information: SecurityInformation,
        _security_descriptor: &[u8],
        _info: &OperationInfo<'_, Self>,
        _context: &Self::Context,
    ) -> OperationResult<()> {
        // The filesystem interface has no access control lists.
        Err(STATUS_NOT_SUPPORTED)
    }
}
