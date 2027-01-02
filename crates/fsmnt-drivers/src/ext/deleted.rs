//! Deleted files, from the inode tables, the journal and the directories.

use alloc::string::String;
use alloc::vec::Vec;

use fs_ext::{DeletedEvidence as Evidence, DeletedSpace, ExtDeletedFile, ExtDeletedFiles};
use fs_ext::{ExtError, ExtPositionedFile};
use fsmnt_parser_core::io::{ReadAt, Seek, SeekFrom};
use fsmnt_parser_core::memory::{OutOfMemory, try_box, try_format, try_to_vec};
use fsmnt_vfs::{DeletedContent, DeletedEvidence, DeletedFile, FsError, FsResult, Progress};

use super::target::Target;
use super::{ExtFormat, ts_to_utc};
use crate::adapter::{AtPath, string_from_bytes};

/// Returns the files that an earlier call found, or looks for them.
fn found<'f, R: ReadAt>(
    format: &'f ExtFormat<R>,
    progress: &mut dyn Progress,
) -> FsResult<&'f ExtDeletedFiles> {
    if let Some(files) = format.deleted.get() {
        return Ok(files);
    }
    let files = format.with_reader(|ext, reader| {
        let length = reader.seek(SeekFrom::End(0)).map_err(ExtError::from)?;
        ext.deleted_files(reader, length, progress)
    });
    // Two requests at the same time can both look for the files, and nobody waits.
    let _ = format.deleted.set(try_box(files.at("/")?)?);
    Ok(format.deleted.get().expect("one of the requests set it"))
}

/// The number for [`DeletedFile::id`].
fn id(file: &ExtDeletedFile) -> u64 {
    u64::from(file.transaction) << 32 | u64::from(file.inode_number)
}

pub(super) fn find<R: ReadAt>(
    format: &ExtFormat<R>,
    progress: &mut dyn Progress,
) -> FsResult<Vec<DeletedFile>> {
    let found = found(format, progress)?.files();
    let mut files = Vec::new();
    files
        .try_reserve_exact(found.len())
        .map_err(OutOfMemory::from)?;
    for file in found {
        files.push(describe(file)?);
    }
    Ok(files)
}

fn describe(file: &ExtDeletedFile) -> Result<DeletedFile, OutOfMemory> {
    Ok(DeletedFile {
        id: id(file),
        path: path(file)?,
        is_orphan: file.is_orphan,
        is_dir: file.is_directory,
        size: file.size,
        modified: file.modified.and_then(ts_to_utc),
        content: match file.space {
            DeletedSpace::Free => DeletedContent::Free,
            DeletedSpace::PartlyReused => DeletedContent::PartlyReused,
            DeletedSpace::Reused => DeletedContent::Reused,
            DeletedSpace::Unknown => DeletedContent::Unknown,
            DeletedSpace::InodeInUse => DeletedContent::RecordReused,
        },
        evidence: match file.evidence {
            Evidence::Inode | Evidence::Name => DeletedEvidence::Last,
            Evidence::Journal => DeletedEvidence::Earlier,
        },
    })
}

fn path(file: &ExtDeletedFile) -> Result<String, OutOfMemory> {
    if file.path.is_empty() {
        try_format(format_args!("inode-{}", file.inode_number))
    } else {
        string_from_bytes(try_to_vec(&file.path)?)
    }
}

pub(super) fn open<R: ReadAt>(
    format: &ExtFormat<R>,
    deleted: &DeletedFile,
) -> FsResult<(Target, ExtPositionedFile)> {
    let found = found(format, &mut fsmnt_vfs::NoProgress)?;
    let halves = [deleted.id & u64::from(u32::MAX), deleted.id >> 32];
    let [inode_number, transaction] =
        halves.map(|half| u32::try_from(half).expect("a half has 32 bits"));
    let file = found.get(inode_number, transaction);
    let file = file.ok_or_else(|| FsError::with_path(FsError::NotFound, &deleted.path))?;
    let stream = file.open(&format.ext).at(&deleted.path)?;
    Ok((Target::Inode(inode_number), stream))
}
