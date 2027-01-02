//! The exFAT adapter over a source that can change.

use chrono::{DateTime, Utc};
use fs_exfat::{
    ExFat, ExFatAttributeChange, ExFatError, ExFatFileAttributes, ExFatHandle, ExFatTimestamp,
    ExFatWriter,
};
use fsmnt_parser_core::io::{Read, Seek, StagedSectors, StagedSource, Write, WriteAt};
use fsmnt_parser_core::memory::Shared;
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{FsMetadata, FsResult, MetadataChange};

use super::{ExFatFilesystem, ExFatFormat, read_entries, ts_to_utc};
use crate::adapter::slots::nearest_time;
use crate::adapter::{FormatFilesystem, WritableFormat, WritableVolume, volume_writer};

/// An `exFAT` volume that can change its source.
pub type WritableExFatFilesystem<T> = WritableVolume<ExFatFormat<StagedSource<T>>>;

impl<T: WriteAt> WritableFormat for ExFatFormat<StagedSource<T>> {
    type Device = T;
    type Writer = ExFatWriter;
    const NAME: &'static str = "exFAT";

    fn open(device: T, stage: Shared<StagedSectors>) -> FsResult<FormatFilesystem<Self>> {
        ExFatFilesystem::new(StagedSource::new(device, stage))
    }

    fn device(&self) -> &T {
        self.reader.source()
    }
}

volume_writer!(ExFatWriter {
    error: ExFatError,
    handle: ExFatHandle,
    time: ExFatTimestamp,
    change: ExFatAttributeChange,
    attributes: ExFatFileAttributes,
    volume: exfat,
    convert: stored_time,
    new_file: new_file,
    read_directory: |exfat: &ExFat, entries, device, from, visit| {
        read_entries(entries, device, exfat.cluster_size(), from, visit)
    },
    // The entry of the label has no time.
    set_label: |writer: &ExFatWriter, device, label, _| writer.set_label(device, label),
});

fn stored_time(time: DateTime<Utc>) -> ExFatTimestamp {
    // The start of 1980 is a valid value, if there is an error against expectation. Its
    // last part is a valid offset of 0 from UTC.
    ExFatTimestamp::from_chrono(nearest_time(time)).unwrap_or(ExFatTimestamp::new(
        1 << 5 | 1,
        0,
        0,
        0x80,
    ))
}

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
