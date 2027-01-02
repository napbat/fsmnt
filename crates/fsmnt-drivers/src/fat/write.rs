//! The FAT adapter over a source that can change.

use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fs_fat::{
    Fat, FatAttributeChange, FatAttributes, FatDirEntries, FatError, FatHandle, FatTime, FatWriter,
};
use fsmnt_parser_core::io::{Read, Seek, StagedSectors, StagedSource, Write, WriteAt};
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{FsEntry, FsMetadata, FsResult, MetadataChange};

use super::{FatFilesystem, FatFormat, fat_time_to_datetime, list};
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
    start: FatTime::new(1 << 5 | 1, 0, 0),
    convert: stored_time,
    new_file: new_file,
    list: list_directory,
});

/// FAT cannot store a time before 1980 or after 2107.
fn stored_time(time: DateTime<Utc>) -> Option<FatTime> {
    FatTime::try_from(time).ok()
}

fn new_file(time: FatTime) -> FsMetadata {
    FsMetadata {
        created: fat_time_to_datetime(time),
        modified: fat_time_to_datetime(FatTime::new(time.raw_date(), time.raw_time(), 0)),
        accessed: fat_time_to_datetime(FatTime::from_date(time.raw_date())),
        ..FsMetadata::default()
    }
}

fn list_directory<T: Read + Seek>(
    _fat: &Fat,
    entries: FatDirEntries<'_>,
    device: &mut T,
) -> Result<Vec<FsEntry>, FatError> {
    list(entries, device)
}
