//! Deleted files, from the records of the Master File Table that no file uses.

use std::collections::HashMap;
use std::io::{Read, Seek};

use fs_ntfs::{
    ClusterStatus, DeletedFileScanConfig, KnownNtfsFileRecordNumber, Ntfs, NtfsDeletedFile,
    NtfsDeletedFileScanner, NtfsFile, NtfsFileFlags,
};
use fsmnt_vfs::{DeletedContent, DeletedFile, FsError, FsResult, OpenedFile, Progress};

use super::{NtfsNode, failed_to, ntfs_time_to_datetime};
use crate::adapter::{CachedTarget, with_read_ahead};

/// The records between two reports of the progress.
const REPORT_INTERVAL: u64 = 4096;
/// The largest number of directories above a file.
const MAX_DEPTH: usize = 4096;

/// A file record and its sequence number at one time.
type Reference = (u64, u16);

fn id((record, sequence): Reference) -> u64 {
    u64::from(sequence) << 48 | record
}

/// Find the deleted files. The progress is the number of file records.
pub(super) fn find<R: Read + Seek + Send>(
    ntfs: &Ntfs,
    reader: &mut R,
    progress: &mut dyn Progress,
) -> FsResult<Vec<DeletedFile>> {
    let records = ntfs
        .mft_entries(reader)
        .map_err(failed_to("find the Master File Table"))?
        .total_records()
        .max(1);
    let length = records * u64::from(ntfs.file_record_size());
    let mut found = Vec::new();
    with_read_ahead(reader, length, |reader| -> FsResult<()> {
        let config = DeletedFileScanConfig {
            check_clusters: false,
            ..DeletedFileScanConfig::default()
        };
        let mut scanner = NtfsDeletedFileScanner::with_config(ntfs, reader, config)
            .map_err(failed_to("find the deleted files"))?;
        let mut reported = None;
        while let Some(file) = scanner.next(ntfs, reader) {
            // A damaged record, or one that was never used, describes no file.
            let Ok(file) = file else { continue };
            let step = file.record_number / REPORT_INTERVAL;
            if reported != Some(step) {
                reported = Some(step);
                if !progress.report(file.record_number, records) {
                    return Err(FsError::Cancelled);
                }
            }
            if file.name.is_some() {
                found.push(file);
            }
        }
        Ok(())
    })?;
    check_clusters(ntfs, reader, &mut found)?;
    progress.report(records, records);

    let mut directories = Directories {
        ntfs,
        paths: HashMap::new(),
    };
    Ok(found
        .into_iter()
        .map(|file| describe(file, &mut directories, reader))
        .collect())
}

/// Look up the clusters of all files, in the order of the disk.
fn check_clusters<R: Read + Seek + Send>(
    ntfs: &Ntfs,
    reader: &mut R,
    files: &mut [NtfsDeletedFile],
) -> FsResult<()> {
    let mut runs: Vec<_> = files
        .iter_mut()
        .flat_map(|file| &mut file.data_runs)
        .filter(|run| run.status == ClusterStatus::Unknown)
        .collect();
    runs.sort_unstable_by_key(|run| run.cluster_offset);
    let mut bitmap = ntfs
        .cluster_bitmap(reader)
        .map_err(failed_to("find the cluster bitmap"))?;
    let length = bitmap.total_clusters().div_ceil(8);
    with_read_ahead(reader, length, |reader| {
        for run in runs {
            if let Ok(range) = bitmap.range_status(reader, run.cluster_offset, run.cluster_count) {
                run.status = range.into();
            }
        }
    });
    Ok(())
}

fn describe<R: Read + Seek>(
    file: NtfsDeletedFile,
    directories: &mut Directories<'_>,
    reader: &mut R,
) -> DeletedFile {
    let parent = file.parent_record_number.zip(file.parent_sequence_number);
    let (directory, is_orphan) = match parent {
        Some(parent) => directories.path(parent, reader),
        None => (String::new(), true),
    };
    let name = file.name.as_deref().unwrap_or_default();
    DeletedFile {
        id: id((file.record_number, file.sequence_number)),
        path: join(&directory, name),
        is_orphan,
        is_dir: file.is_directory,
        size: file.logical_size,
        modified: file.modified.and_then(ntfs_time_to_datetime),
        content: content(&file),
    }
}

fn content(file: &NtfsDeletedFile) -> DeletedContent {
    let mut is_free = false;
    let mut is_reused = false;
    for run in &file.data_runs {
        match run.status {
            ClusterStatus::Sparse => {}
            ClusterStatus::AllFree => is_free = true,
            ClusterStatus::AllAllocated => is_reused = true,
            ClusterStatus::Mixed => (is_free, is_reused) = (true, true),
            ClusterStatus::Unknown => return DeletedContent::Unknown,
        }
    }
    match (is_free, is_reused) {
        // The record itself has the content of a small file.
        (_, false) => DeletedContent::Free,
        (true, true) => DeletedContent::PartlyReused,
        (false, true) => DeletedContent::Reused,
    }
}

/// The paths of the directories that had deleted files.
struct Directories<'n> {
    ntfs: &'n Ntfs,
    /// Each path, and whether a directory above it is missing.
    paths: HashMap<Reference, (String, bool)>,
}

impl Directories<'_> {
    fn path<R: Read + Seek>(&mut self, directory: Reference, reader: &mut R) -> (String, bool) {
        let root = KnownNtfsFileRecordNumber::RootDirectory.as_u64();
        // The directories without a known path, from the lowest one up.
        let mut unknown = Vec::new();
        let mut next = Some(directory);
        let (mut path, mut is_orphan) = loop {
            let Some(reference) = next else {
                break (String::new(), true);
            };
            if reference.0 == root {
                break (String::new(), false);
            }
            if let Some(known) = self.paths.get(&reference) {
                break known.clone();
            }
            // Damaged directories can hold each other.
            if unknown.len() == MAX_DEPTH {
                break (String::new(), true);
            }
            match self.name_and_parent(reference, reader) {
                Some((name, parent)) => {
                    unknown.push((reference, Some(name)));
                    next = Some(parent);
                }
                None => {
                    unknown.push((reference, None));
                    next = None;
                }
            }
        };
        while let Some((reference, name)) = unknown.pop() {
            match name {
                Some(name) => path = join(&path, &name),
                None => is_orphan = true,
            }
            self.paths.insert(reference, (path.clone(), is_orphan));
        }
        (path, is_orphan)
    }

    /// Read a directory, if its record still describes the same one.
    fn name_and_parent<R: Read + Seek>(
        &self,
        reference: Reference,
        reader: &mut R,
    ) -> Option<(String, Reference)> {
        let file = self.ntfs.file(reader, reference.0).ok()?;
        if !file.is_directory() || !is_same(&file, reference.1) {
            return None;
        }
        let names = file.name_pair(reader, None)?.ok()?;
        let parent = names.primary.parent_directory_reference();
        Some((
            names.primary.name().to_string_lossy(),
            (parent.file_record_number(), parent.sequence_number()),
        ))
    }
}

/// NTFS counts the sequence number up when it deletes a file.
fn is_same(file: &NtfsFile<'_>, sequence: u16) -> bool {
    if file.flags().contains(NtfsFileFlags::IN_USE) {
        file.sequence_number() == sequence
    } else {
        // The count leaves out 0.
        file.sequence_number() == sequence.checked_add(1).unwrap_or(1)
    }
}

fn join(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

/// Open the content of a deleted file that [`find`] found.
pub(super) fn open<R: Read + Seek>(
    ntfs: &Ntfs,
    reader: &mut R,
    deleted: &DeletedFile,
) -> FsResult<OpenedFile> {
    if deleted.is_dir {
        return Err(FsError::NotAFile(deleted.path.clone()));
    }
    let record = deleted.id & ((1 << 48) - 1);
    let file = ntfs
        .file(reader, record)
        .map_err(failed_to("read the deleted file"))?;
    let is_same = id((record, file.sequence_number())) == deleted.id;
    if !is_same || file.flags().contains(NtfsFileFlags::IN_USE) {
        return Err(FsError::NotFound(deleted.path.clone()));
    }
    let data = file
        .data(reader, "")
        .ok_or_else(|| FsError::NotAFile(deleted.path.clone()))?
        .map_err(failed_to("find the content of the deleted file"))?;
    let data = data
        .to_attribute()
        .and_then(|attribute| attribute.value(reader)?.into_owned(reader))
        .map_err(failed_to("open the content of the deleted file"))?;
    let mut metadata = deleted.metadata();
    metadata.size = data.len();
    let mut target = CachedTarget::new(NtfsNode {
        record_number: record,
        is_directory: Some(false),
    });
    target.file = Some(data);
    Ok(OpenedFile::new(deleted.path.as_str(), metadata, target))
}
