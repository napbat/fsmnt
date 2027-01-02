//! Tells which fscrypt keys a volume asks for.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use fs_f2fs::{F2FS_ROOT_INODE, F2fs, F2fsError, F2fsFileType};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string, try_to_string};
use tracing::debug;

use crate::fscrypt::{CENSUS_MAX_DEPTH, CENSUS_MAX_DIRECTORIES, KeyCensus, child_path};

/// Returns the notices about the encryption of a volume, or nothing if no directory near
/// the root is encrypted.
///
/// Damage only makes the list shorter.
///
/// # Errors
///
/// Returns an error if an allocation fails.
#[inline(never)]
pub(super) fn notices<R: ReadAt>(volume: &F2fs<R>) -> Result<Vec<String>, OutOfMemory> {
    if !volume.superblock().supports_encryption() {
        return Ok(Vec::new());
    }
    let mut census = KeyCensus::default();
    let mut waiting = VecDeque::new();
    waiting.try_reserve(1)?;
    waiting.push_back((F2FS_ROOT_INODE, try_to_string("/")?, 0));
    for _ in 0..CENSUS_MAX_DIRECTORIES {
        let Some((directory, path, depth)) = waiting.pop_front() else {
            break;
        };
        let Some(inode) = unless_damaged(volume.inode(directory))? else {
            continue;
        };
        let Some(policy) = unless_damaged(volume.fscrypt_policy(directory))? else {
            continue;
        };
        if let Some(policy) = policy {
            let is_registered = volume.has_fscrypt_key(&policy);
            census.record(&policy, inode.is_casefolded(), is_registered, path)?;
            // All files below have the same policy.
            continue;
        }
        if depth == CENSUS_MAX_DEPTH {
            continue;
        }
        let Some(entries) = unless_damaged(volume.read_dir(directory))? else {
            continue;
        };
        for entry in entries {
            if entry.file_type() == F2fsFileType::Directory {
                let path = child_path(&path, &try_lossy_string(entry.name())?)?;
                waiting.try_reserve(1)?;
                waiting.push_back((entry.inode(), path, depth + 1));
            }
        }
    }
    if census.is_empty() {
        return Ok(Vec::new());
    }
    census.into_notices(volume.fscrypt_key_count())
}

fn unless_damaged<T>(result: Result<T, F2fsError>) -> Result<Option<T>, OutOfMemory> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(F2fsError::OutOfMemory) => Err(OutOfMemory),
        Err(error) => {
            debug!(%error, "the search for fscrypt policies skipped a damaged directory");
            Ok(None)
        }
    }
}
