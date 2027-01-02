//! Directory listing for the ext adapter.
//!
//! [`list`] is the body of [`Format::list`](crate::adapter::Format::list).

use alloc::vec::Vec;
use core::ops::ControlFlow;

use fs_ext::{Ext, ExtError};
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_to_vec};
use fsmnt_parser_core::traverse::{EntryKind, FsDirectory};
use fsmnt_vfs::{
    FileKind, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, ListDetail, ListEntry,
    ListOutcome, ListPosition,
};
use tracing::debug;

use super::metadata_of;
use crate::adapter::{AtPath, FormatError, ListVisitor, link_flags, string_from_bytes};
use crate::posix::{Attempt, text};

/// Directory-entry `file_type` byte for a directory (`EXT4_FT_DIR`).
///
/// On filesystems without the `FILETYPE` feature this byte is always 0 and
/// the kind must come from the child inode instead.
pub(super) const EXT4_FT_DIR: u8 = 2;
/// Directory-entry `file_type` byte for a symlink (`EXT4_FT_SYMLINK`).
pub(super) const EXT4_FT_SYMLINK: u8 = 7;

/// Build the metadata and flags for one child inode, degrading gracefully.
///
/// A failed inode read falls back to the raw dirent `file_type` byte, so a
/// single corrupt child only sparsifies its own entry instead of aborting
/// the whole listing. Where that byte is absent (no `FILETYPE` feature) the
/// entry is reported as an unknown kind: neither directory nor symlink.
fn describe<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    file_type: u8,
) -> FsResult<(FsMetadata, FsEntryFlags)> {
    let inode = match ext.inode(reader, inum) {
        Ok(inode) => Some(inode),
        // This says nothing about the inode.
        Err(ExtError::OutOfMemory) => return Err(FsError::OutOfMemory),
        Err(_) => None,
    };
    let Some(inode) = inode else {
        let metadata = FsMetadata {
            is_dir: file_type == EXT4_FT_DIR,
            is_symlink: file_type == EXT4_FT_SYMLINK,
            ..FsMetadata::default()
        };
        return Ok((metadata, link_flags(file_type == EXT4_FT_SYMLINK)));
    };

    Ok((metadata_of(&inode), link_flags(inode.is_symlink())))
}

/// List the directory at `inum`. `path` is only for an error.
///
/// Runs in two passes. The first is purely structural and uses
/// `raw_entries`, so iterator errors can only come from dirent parsing and
/// never from a per-child inode read. The second fills in content,
/// best-effort per entry.
///
/// # Errors
///
/// Returns an error if `inum` is not a directory or its dirent blocks
/// cannot be parsed.
pub(super) fn list<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    path: &str,
) -> FsResult<Vec<FsEntry>> {
    let raw = names(ext, reader, inum, path)?;

    let mut entries = Vec::new();
    entries
        .try_reserve_exact(raw.len())
        .map_err(OutOfMemory::from)?;
    for (name_bytes, entry_inum, file_type) in raw {
        let (metadata, flags) = describe(ext, reader, entry_inum, file_type)?;

        entries.push(FsEntry {
            name: string_from_bytes(name_bytes)?,
            flags,
            file_id: Some(u64::from(entry_inum)),
            metadata,
        });
    }
    Ok(entries)
}

/// The type that the byte of a directory entry states.
const fn kind_of(file_type: u8) -> Option<FileKind> {
    Some(match file_type {
        1 => FileKind::File,
        EXT4_FT_DIR => FileKind::Directory,
        3 => FileKind::CharDevice,
        4 => FileKind::BlockDevice,
        5 => FileKind::Pipe,
        6 => FileKind::Socket,
        EXT4_FT_SYMLINK => FileKind::Symlink,
        _ => return None,
    })
}

/// List the directory at `inum` from a position, in the order of the hashes.
///
/// # Errors
///
/// As [`list`].
pub(super) fn list_from<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    (inum, path): (u32, &str),
    from: ListPosition,
    detail: ListDetail,
    visit: &mut ListVisitor<'_>,
) -> FsResult<ListOutcome> {
    // The names of some blocks are in memory first, so the source is free for the inodes.
    let mut attempt = Attempt::new();
    let mut directory = ext.directory_at(inum);
    let flow = directory.list_from(reader, from.to_raw(), |reader, found| {
        let mut show = || -> FsResult<ControlFlow<()>> {
            let name = text(found.name())?;
            let mut entry = ListEntry::new(&name, ListPosition::from_raw(found.next()));
            entry.file_id = Some(found.inode_number().into());
            entry.kind = kind_of(found.file_type());
            entry.flags = link_flags(found.file_type() == EXT4_FT_SYMLINK);
            if detail == ListDetail::Names {
                return Ok(visit(&entry));
            }
            let (metadata, flags) = describe(ext, reader, found.inode_number(), found.file_type())?;
            entry.flags = flags;
            entry.metadata = Some(&metadata);
            Ok(visit(&entry))
        };
        attempt.step(show())
    });
    attempt.finish(flow.at(path)?)
}

/// The `(name, inode, file_type)` triple of every entry in `inum`.
///
/// Structural by preference: `raw_entries` never reads a child inode, so a
/// parse failure is the only thing that can abort the listing. An
/// fscrypt-encrypted directory is the exception, because there the bytes
/// are only a name once decrypted:
///
/// * with the master key registered, the decrypting iterator yields the
///   plaintext names — the whole point of supplying a key;
/// * without it, entries present as `base64url(fscrypt_nokey_name)`, the
///   same stable ASCII a kernel `readdir()` returns for a volume mounted
///   with no key. The raw ciphertext is not a name in any encoding and
///   would reach the mount as a run of replacement characters.
fn names<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    path: &str,
) -> FsResult<Vec<(Vec<u8>, u32, u8)>> {
    let encrypted = match ext.inode(reader, inum) {
        Ok(inode) => inode.is_encrypted(),
        // Without this, the listing would have the encrypted names.
        Err(ExtError::OutOfMemory) => return Err(FsError::OutOfMemory),
        Err(_) => false,
    };
    if encrypted {
        match decrypted_names(ext, reader, inum) {
            Ok(entries) => return Ok(entries),
            Err(ExtError::MissingFscryptKey { key_ref, .. }) => {
                debug!(
                    inode = inum,
                    %path,
                    %key_ref,
                    "listing an encrypted directory in the kernel's no-key form"
                );
            }
            Err(e) => return Err(e.at(path)),
        }
    }
    structural_names(ext, reader, inum, path, encrypted)
}

/// Entry names as the on-disk dirents carry them, in the kernel's no-key
/// presentation form when the directory is encrypted.
fn structural_names<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
    path: &str,
    encrypted: bool,
) -> FsResult<Vec<(Vec<u8>, u32, u8)>> {
    let mut raw = Vec::new();
    let mut dir = ext.directory_at(inum);
    let mut iter = dir.raw_entries(reader).at(path)?;
    while let Some(entry) = iter.try_next(reader).at(path)? {
        let name_bytes = entry.name_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let name = if encrypted {
            entry.name_nokey_encoded()?
        } else {
            try_to_vec(name_bytes)?
        };
        try_push(&mut raw, (name, entry.inode_number(), entry.file_type()))?;
    }
    Ok(raw)
}

/// Entry names decrypted with a registered fscrypt master key.
///
/// # Errors
///
/// Returns `ExtError::MissingFscryptKey` when no registered key covers this
/// directory's policy, which is the caller's cue to fall back to the no-key
/// presentation.
fn decrypted_names<R: Read + Seek>(
    ext: &Ext,
    reader: &mut R,
    inum: u32,
) -> Result<Vec<(Vec<u8>, u32, u8)>, ExtError> {
    let mut named = Vec::new();
    let mut dir = ext.directory_at(inum);
    let mut iter = dir.entries(reader)?;
    while let Some(entry) = iter.try_next(reader)? {
        let name = entry.name_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let name = try_to_vec(name)?;
        try_push(
            &mut named,
            (name, entry.inode_number(), file_type(entry.kind())),
        )?;
    }
    Ok(named)
}

/// The dirent `file_type` byte a resolved [`EntryKind`] corresponds to.
///
/// The decrypting iterator resolves the kind instead of passing the byte
/// through, so this puts it back into the form [`describe`] wants as its
/// fallback. Values are `EXT4_FT_*` from `fs/ext4/ext4.h`.
const fn file_type(kind: EntryKind) -> u8 {
    match kind {
        EntryKind::File => 1,
        EntryKind::Directory => EXT4_FT_DIR,
        EntryKind::CharDevice => 3,
        EntryKind::BlockDevice => 4,
        EntryKind::Fifo => 5,
        EntryKind::Socket => 6,
        EntryKind::Symlink => EXT4_FT_SYMLINK,
        EntryKind::Other => 0,
    }
}
