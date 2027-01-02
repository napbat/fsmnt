//! The FAT adapter over a source that can change.

use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fs_fat::{
    Fat, FatAttributeChange, FatAttributes, FatDirEntries, FatError, FatHandle, FatTime, FatWriter,
};
use fsmnt_parser_core::io::{Read, Seek, Write, WriteAt};
use fsmnt_vfs::{FsEntry, FsResult, MetadataChange};

use super::{FatFilesystem, FatFormat, list};
use crate::adapter::{FormatFilesystem, WritableFormat, WritableVolume, volume_writer};

/// A FAT volume that can change its source.
pub type WritableFatFilesystem<T> = WritableVolume<FatFormat<T>>;

impl<T: WriteAt> WritableFormat for FatFormat<T> {
    type Device = T;
    type Writer = FatWriter;
    const NAME: &'static str = "FAT";

    fn open(device: T) -> FsResult<FormatFilesystem<Self>> {
        FatFilesystem::new(device)
    }

    fn device(&self) -> &T {
        &self.reader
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
    list: list_directory,
});

/// FAT cannot store a time before 1980 or after 2107.
fn stored_time(time: DateTime<Utc>) -> Option<FatTime> {
    FatTime::try_from(time).ok()
}

fn list_directory<T: Read + Seek>(
    _fat: &Fat,
    entries: FatDirEntries<'_>,
    device: &mut T,
) -> Result<Vec<FsEntry>, FatError> {
    list(entries, device)
}
