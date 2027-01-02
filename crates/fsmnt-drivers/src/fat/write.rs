//! The FAT adapter over a source that can change.

use chrono::{DateTime, Utc};
use fs_fat::{FatAttributeChange, FatAttributes, FatError, FatHandle, FatTime, FatWriter};
use fsmnt_parser_core::io::{Read, Seek, StagedSectors, StagedSource, Write, WriteAt};
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{FsMetadata, FsResult, MetadataChange};

use super::{FatFilesystem, FatFormat, fat_time_to_datetime, read_entries};
use crate::adapter::slots::nearest_time;
use crate::adapter::{FormatFilesystem, WritableFormat, WritableVolume, volume_writer};

/// A FAT volume that can change its source.
pub type WritableFatFilesystem<T> = WritableVolume<FatFormat<StagedSource<T>>>;

impl<T: WriteAt> WritableFormat for FatFormat<StagedSource<T>> {
    type Device = T;
    type Writer = FatWriter;
    const NAME: &'static str = "FAT";

    fn open(device: T, stage: Shared<StagedSectors>) -> FsResult<FormatFilesystem<Self>> {
        FatFilesystem::new(StagedSource::new(device, stage))
    }

    fn device(&self) -> &T {
        self.reader.source()
    }
}

volume_writer!(FatWriter {
    error: FatError,
    handle: FatHandle,
    time: FatTime,
    change: FatAttributeChange,
    attributes: FatAttributes,
    volume: fat,
    convert: stored_time,
    new_file: new_file,
    read_directory: |_, entries, device, from, visit| read_entries(entries, device, from, visit),
    set_label: FatWriter::set_label,
});

fn stored_time(time: DateTime<Utc>) -> FatTime {
    // The start of 1980 is a valid value, if there is an error against expectation.
    FatTime::try_from(nearest_time(time)).unwrap_or(FatTime::from_date(1 << 5 | 1))
}

fn new_file(time: FatTime) -> FsMetadata {
    FsMetadata {
        created: fat_time_to_datetime(time),
        modified: fat_time_to_datetime(FatTime::new(time.raw_date(), time.raw_time(), 0)),
        accessed: fat_time_to_datetime(FatTime::from_date(time.raw_date())),
        ..FsMetadata::default()
    }
}
