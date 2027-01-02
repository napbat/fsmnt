//! The exFAT adapter over a source that can change.

use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fs_exfat::{
    ExFat, ExFatAttributeChange, ExFatDirEntries, ExFatError, ExFatFileAttributes, ExFatHandle,
    ExFatTimestamp, ExFatWriter,
};
use fsmnt_parser_core::io::{Read, Seek, Write, WriteAt};
use fsmnt_vfs::{FsEntry, FsResult, MetadataChange};

use super::{ExFatFilesystem, ExFatFormat, list};
use crate::adapter::{FormatFilesystem, WritableFormat, WritableVolume, volume_writer};

/// An `exFAT` volume that can change its source.
pub type WritableExFatFilesystem<T> = WritableVolume<ExFatFormat<T>>;

impl<T: WriteAt> WritableFormat for ExFatFormat<T> {
    type Device = T;
    type Writer = ExFatWriter;
    const NAME: &'static str = "exFAT";

    fn open(device: T) -> FsResult<FormatFilesystem<Self>> {
        ExFatFilesystem::new(device)
    }

    fn device(&self) -> &T {
        &self.reader
    }
}

volume_writer!(ExFatWriter {
    error: ExFatError,
    handle: ExFatHandle,
    time: ExFatTimestamp,
    change: ExFatAttributeChange,
    attributes: ExFatFileAttributes,
    volume: exfat,
    // The last value is a valid offset of 0 from UTC.
    start: ExFatTimestamp::new(1 << 5 | 1, 0, 0, 0x80),
    convert: ExFatTimestamp::from_chrono,
    list: list_directory,
});

fn list_directory<T: Read + Seek>(
    exfat: &ExFat,
    entries: ExFatDirEntries<'_>,
    device: &mut T,
) -> Result<Vec<FsEntry>, ExFatError> {
    list(entries, device, exfat.cluster_size())
}
