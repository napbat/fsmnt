//! Listings with the positions of the kernel.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use rustix::fs::{FileType, RawDir, RawDirEntry, SeekFrom, seek};

use super::{Visitor, file_id, file_kind, metadata_from_std};
use crate::{FileKind, ListDetail, ListEntry, ListOutcome, ListPosition};

/// The bytes of one read of the directory. An entry has at most 280.
const PART: usize = 32 * 1024;
/// The position of Linux after the last entry of a directory with a hash tree. It is past
/// the last one of [`ListPosition`].
const KERNEL_END: u64 = i64::MAX.cast_unsigned();

/// An open directory. Its handle has one position, so a request locks it for the system
/// calls that use the position, and not for its visitor.
pub(super) struct Entries {
    file: File,
    position: Mutex<()>,
}

impl Entries {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            position: Mutex::new(()),
        })
    }

    pub(super) fn list(
        &self,
        path: &Path,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut Visitor<'_>,
    ) -> io::Result<ListOutcome> {
        let mut buffer = Vec::with_capacity(PART);
        let mut position = from;
        loop {
            let mut part = RawDir::new(&self.file, buffer.spare_capacity_mut());
            let mut entry = {
                let _position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
                let start = if position == ListPosition::MAX {
                    KERNEL_END
                } else {
                    position.to_raw()
                };
                seek(&self.file, SeekFrom::Start(start))?;
                // Only this call reads the directory. The next ones take from the buffer.
                part.next()
            };
            loop {
                let Some(raw) = entry.transpose()? else {
                    return Ok(ListOutcome::End);
                };
                let next = raw.next_entry_cookie().min(ListPosition::MAX.to_raw());
                position = ListPosition::from_raw(next);
                if visit_entry(path, &raw, position, detail, visit)?.is_break() {
                    return Ok(ListOutcome::Stopped);
                }
                if part.is_buffer_empty() {
                    break;
                }
                entry = part.next();
            }
        }
    }
}

fn visit_entry(
    path: &Path,
    raw: &RawDirEntry<'_>,
    next: ListPosition,
    detail: ListDetail,
    visit: &mut Visitor<'_>,
) -> io::Result<ControlFlow<()>> {
    let bytes = raw.file_name().to_bytes();
    if matches!(bytes, b"." | b"..") {
        return Ok(ControlFlow::Continue(()));
    }
    let name = String::from_utf8_lossy(bytes);
    let mut entry = ListEntry::new(&name, next);
    entry.kind = kind(raw.file_type());
    entry.file_id = Some(raw.ino());
    if detail == ListDetail::Names && entry.kind.is_some() {
        return Ok(visit(&entry));
    }
    let metadata = match std::fs::symlink_metadata(path.join(OsStr::from_bytes(bytes))) {
        Ok(metadata) => metadata,
        // Another program removed it in between.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ControlFlow::Continue(()));
        }
        Err(error) => return Err(error),
    };
    entry.kind = file_kind(metadata.file_type());
    entry.file_id = file_id(&metadata);
    let metadata = metadata_from_std(&metadata);
    entry.metadata = Some(&metadata);
    Ok(visit(&entry))
}

fn kind(file_type: FileType) -> Option<FileKind> {
    Some(match file_type {
        FileType::RegularFile => FileKind::File,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        FileType::Fifo => FileKind::Pipe,
        FileType::Socket => FileKind::Socket,
        FileType::CharacterDevice => FileKind::CharDevice,
        FileType::BlockDevice => FileKind::BlockDevice,
        FileType::Unknown => return None,
    })
}
