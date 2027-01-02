//! Listings of a host directory.

use std::fs::{self, FileType, Metadata};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use super::{io_error, metadata_from_std};
use crate::{
    FileKind, FsEntry, FsEntryFlags, FsError, FsResult, ListDetail, ListEntry, ListOutcome,
    ListPosition,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(target_os = "linux"))]
mod stream;

#[cfg(target_os = "linux")]
use self::linux::Entries;
#[cfg(not(target_os = "linux"))]
use self::stream::Entries;

/// The function that gets the entries of a listing.
type Visitor<'v> = dyn FnMut(&ListEntry<'_>) -> ControlFlow<()> + 'v;

/// An open directory of the host.
pub(super) struct HostDirectory {
    path: PathBuf,
    entries: Entries,
}

impl HostDirectory {
    pub(super) fn open(path: PathBuf) -> io::Result<Self> {
        let entries = Entries::open(&path)?;
        Ok(Self { path, entries })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn list(
        &self,
        name: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut Visitor<'_>,
    ) -> FsResult<ListOutcome> {
        self.entries
            .list(&self.path, from, detail, visit)
            .map_err(|error| io_error(name, error))
    }
}

/// Returns the type of a file, if this library has a name for it.
pub(super) fn file_kind(file_type: FileType) -> Option<FileKind> {
    if file_type.is_file() {
        return Some(FileKind::File);
    }
    if file_type.is_dir() {
        return Some(FileKind::Directory);
    }
    if file_type.is_symlink() {
        return Some(FileKind::Symlink);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;

        if file_type.is_fifo() {
            return Some(FileKind::Pipe);
        }
        if file_type.is_socket() {
            return Some(FileKind::Socket);
        }
        if file_type.is_char_device() {
            return Some(FileKind::CharDevice);
        }
        if file_type.is_block_device() {
            return Some(FileKind::BlockDevice);
        }
    }
    None
}

/// Returns the number that the hard links of a file share. Windows tells it only for an open
/// file.
fn file_id(metadata: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    let id = Some(std::os::unix::fs::MetadataExt::ino(metadata));
    #[cfg(not(unix))]
    let id = {
        let _ = metadata;
        None
    };
    id
}

/// Reads a whole directory.
pub(super) fn read_all(resolved: &Path, path: &str) -> FsResult<Vec<FsEntry>> {
    let entries = fs::read_dir(resolved).map_err(|error| io_error(path, error))?;
    let mut result = Vec::new();
    for entry in entries {
        let entry = entry.map_err(FsError::Io)?;
        let metadata = entry.metadata().map_err(FsError::Io)?;
        result.push(FsEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            flags: FsEntryFlags::empty(),
            file_id: file_id(&metadata),
            metadata: metadata_from_std(&metadata),
        });
    }
    Ok(result)
}
