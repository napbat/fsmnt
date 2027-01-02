//! The exFAT adapter over a source that can change.

use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fs_exfat::{
    ExFat, ExFatAttributeChange, ExFatDirEntries, ExFatError, ExFatFileAttributes, ExFatHandle,
    ExFatTimestamp, ExFatWriter,
};
use fsmnt_parser_core::io::{Read, Seek, Write, WriteAt};
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{FsEntry, FsMetadata, FsResult, MetadataChange};

use super::{ExFatFilesystem, ExFatFormat, list, ts_to_utc};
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
    new_file: new_file,
    list: list_directory,
});

fn new_file(time: ExFatTimestamp) -> FsMetadata {
    // The time of the last access has steps of two seconds.
    let (date, seconds) = (time.raw_date(), time.raw_time());
    let accessed = ExFatTimestamp::new(date, seconds, 0, time.utc_offset_raw());
    FsMetadata {
        allocated: Some(0),
        created: ts_to_utc(time),
        modified: ts_to_utc(time),
        accessed: ts_to_utc(accessed),
        ..FsMetadata::default()
    }
}

fn list_directory<T: Read + Seek>(
    exfat: &ExFat,
    entries: ExFatDirEntries<'_>,
    device: &mut T,
) -> Result<Vec<FsEntry>, ExFatError> {
    list(entries, device, exfat.cluster_size())
}
