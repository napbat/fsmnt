//! Deleted files, from the records of the Master File Table that no file uses.

use alloc::string::String;
use alloc::vec::Vec;

use fs_ntfs::{
    ClusterStatus, DeletedFileScanConfig, KnownNtfsFileRecordNumber, Ntfs, NtfsAttributeValueOwned,
    NtfsDeletedFile, NtfsDeletedFileScanner, NtfsFile, NtfsFileFlags,
};
use fsmnt_parser_core::io::{Read, ReadAt, ReadCursor, Seek};
use fsmnt_parser_core::memory::{OutOfMemory, TryMap, try_collect, try_push, try_to_string};
use fsmnt_vfs::{DeletedContent, DeletedEvidence, DeletedFile, FsError, FsResult, Progress};

use super::{NtfsNode, ntfs_time_to_datetime, readable};
use crate::adapter::{AtPath, with_read_ahead};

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
pub(super) fn find(
    ntfs: &Ntfs,
    source: &dyn ReadAt,
    progress: &mut dyn Progress,
) -> FsResult<Vec<DeletedFile>> {
    let mut reader = ReadCursor::new(source);
    let records = ntfs
        .mft_entries(&mut reader)
        .at("/")?
        .total_records()
        .max(1);
    let length = records * u64::from(ntfs.file_record_size());
    let mut found = Vec::new();
    with_read_ahead(source, length, |reader| -> FsResult<()> {
        let config = DeletedFileScanConfig {
            check_clusters: false,
            ..DeletedFileScanConfig::default()
        };
        let mut scanner = NtfsDeletedFileScanner::with_config(ntfs, reader, config).at("/")?;
        let mut reported = None;
        while let Some(file) = scanner.next(ntfs, reader) {
            // A damaged record, or one that was never used, describes no file.
            let Some(file) = readable(file).at("/")? else {
                continue;
            };
            let step = file.record_number / REPORT_INTERVAL;
            if reported != Some(step) {
                reported = Some(step);
                if !progress.report(file.record_number, records) {
                    return Err(FsError::Cancelled);
                }
            }
            if file.name.is_some() {
                try_push(&mut found, file)?;
            }
        }
        Ok(())
    })?;
    check_clusters(ntfs, source, &mut found)?;
    progress.report(records, records);

    let mut directories = Directories {
        ntfs,
        paths: TryMap::new(),
    };
    let mut files = Vec::new();
    files
        .try_reserve_exact(found.len())
        .map_err(OutOfMemory::from)?;
    for file in found {
        files.push(describe(&file, &mut directories, &mut reader)?);
    }
    Ok(files)
}

/// Look up the clusters of all files, in the order of the disk.
fn check_clusters(ntfs: &Ntfs, source: &dyn ReadAt, files: &mut [NtfsDeletedFile]) -> FsResult<()> {
    let runs = files
        .iter_mut()
        .flat_map(|file| &mut file.data_runs)
        .filter(|run| run.status == ClusterStatus::Unknown);
    let mut runs = try_collect(runs)?;
    runs.sort_unstable_by_key(|run| run.cluster_offset);
    let mut bitmap = ntfs.cluster_bitmap(&mut ReadCursor::new(source)).at("/")?;
    let length = bitmap.total_clusters().div_ceil(8);
    with_read_ahead(source, length, |reader| {
        for run in runs {
            let status = bitmap.range_status(reader, run.cluster_offset, run.cluster_count);
            if let Some(range) = readable(status).at("/")? {
                run.status = range.into();
            }
        }
        Ok(())
    })
}

fn describe<R: Read + Seek>(
    file: &NtfsDeletedFile,
    directories: &mut Directories<'_>,
    reader: &mut R,
) -> FsResult<DeletedFile> {
    let parent = file.parent_record_number.zip(file.parent_sequence_number);
    let (directory, is_orphan) = match parent {
        Some(parent) => directories.path(parent, reader)?,
        None => (String::new(), true),
    };
    let name = file.name.as_deref().unwrap_or_default();
    Ok(DeletedFile {
        id: id((file.record_number, file.sequence_number)),
        path: join(&directory, name)?,
        is_orphan,
        is_dir: file.is_directory,
        size: file.logical_size,
        modified: file.modified.and_then(ntfs_time_to_datetime),
        content: content(file),
        evidence: DeletedEvidence::Last,
    })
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
    paths: TryMap<Reference, (String, bool)>,
}

impl Directories<'_> {
    fn path<R: Read + Seek>(
        &mut self,
        directory: Reference,
        reader: &mut R,
    ) -> FsResult<(String, bool)> {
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
            if let Some((path, is_orphan)) = self.paths.get(&reference) {
                break (try_to_string(path)?, *is_orphan);
            }
            // Damaged directories can hold each other.
            if unknown.len() == MAX_DEPTH {
                break (String::new(), true);
            }
            let found = self.name_and_parent(reference, reader)?;
            next = found.as_ref().map(|(_, parent)| *parent);
            try_push(&mut unknown, (reference, found.map(|(name, _)| name)))?;
        };
        while let Some((reference, name)) = unknown.pop() {
            match name {
                Some(name) => path = join(&path, &name)?,
                None => is_orphan = true,
            }
            self.paths
                .insert(reference, (try_to_string(&path)?, is_orphan))?;
        }
        Ok((path, is_orphan))
    }

    /// Read a directory, if its record still describes the same one.
    fn name_and_parent<R: Read + Seek>(
        &self,
        reference: Reference,
        reader: &mut R,
    ) -> FsResult<Option<(String, Reference)>> {
        let Some(file) = readable(self.ntfs.file(reader, reference.0)).at("/")? else {
            return Ok(None);
        };
        if !file.is_directory() || !is_same(&file, reference.1) {
            return Ok(None);
        }
        let Some(names) = file.name_pair(reader, None) else {
            return Ok(None);
        };
        let Some(names) = readable(names).at("/")? else {
            return Ok(None);
        };
        let parent = names.primary.parent_directory_reference();
        Ok(Some((
            names.primary.try_name().at("/")?,
            (parent.file_record_number(), parent.sequence_number()),
        )))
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

fn join(directory: &str, name: &str) -> Result<String, OutOfMemory> {
    let separator = if directory.is_empty() { "" } else { "/" };
    let mut path = String::new();
    path.try_reserve_exact(directory.len() + separator.len() + name.len())?;
    path.extend([directory, separator, name]);
    Ok(path)
}

/// Open the content of a deleted file that [`find`] found.
pub(super) fn open<R: Read + Seek>(
    ntfs: &Ntfs,
    reader: &mut R,
    deleted: &DeletedFile,
) -> FsResult<(NtfsNode, NtfsAttributeValueOwned)> {
    if deleted.is_dir {
        return Err(FsError::with_path(FsError::NotAFile, &deleted.path));
    }
    let record = deleted.id & ((1 << 48) - 1);
    let file = ntfs.file(reader, record).at(&deleted.path)?;
    let is_same = id((record, file.sequence_number())) == deleted.id;
    if !is_same || file.flags().contains(NtfsFileFlags::IN_USE) {
        return Err(FsError::with_path(FsError::NotFound, &deleted.path));
    }
    let data = file
        .data(reader, "")
        .ok_or_else(|| FsError::with_path(FsError::NotAFile, &deleted.path))?
        .at(&deleted.path)?;
    let data = data
        .to_attribute()
        .and_then(|attribute| attribute.value(reader)?.into_owned(reader))
        .at(&deleted.path)?;
    Ok((NtfsNode::new(record), data))
}
