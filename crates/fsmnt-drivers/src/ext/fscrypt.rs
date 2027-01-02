//! fscrypt for the ext adapter: registering the operator's master keys,
//! and walking the tree to find out which keys the volume is asking for.
//!
//! An fscrypt volume opens whether or not the keys are to hand, which is
//! exactly what makes it easy to misread: the tree, the sizes and the
//! timestamps are all there, so a mount with no keys looks like a mount
//! that worked while every encrypted name reads as base64 noise and every
//! encrypted file refuses to be read. The census below is the answer to
//! that — before the volume appears, it says which master keys this
//! filesystem is asking for, which of them were supplied, and where the
//! directories they cover are.
//!
//! Only the walk is ext-specific. Reading a policy, naming its ciphers and
//! wording the notices belong to [`crate::fscrypt`], which any other
//! fscrypt-capable adapter (f2fs, UBIFS) shares.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use fs_ext::{Ext, ExtError, FscryptKeyDescriptor, FscryptMasterKey, FscryptPolicy};
use fsmnt_driver_api::{FscryptKeyRef, FscryptKeySpec};
use fsmnt_parser_core::io::{Read, ReadAt, ReadCursor, Seek};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string, try_push, try_to_string};
use fsmnt_vfs::FsResult;
use tracing::debug;

use crate::fscrypt::{
    CENSUS_MAX_DEPTH, CENSUS_MAX_DIRECTORIES, KeyCensus, child_path, key_reference,
};

use super::dir::EXT4_FT_DIR;
use super::{EXT4_ROOT_INO, ExtOpenError, Reader};

/// Register each supplied master key with the opened filesystem.
///
/// The keys are numbered as the caller gave them, because that is how an
/// operator can find the one that was wrong: nothing else about a key is
/// safe to put in an error message.
///
/// # Errors
///
/// Returns an error when a key is not a length fscrypt accepts, or when a
/// v1 key is too short for v1 key derivation.
pub(super) fn register_keys(ext: &mut Ext, specs: &[FscryptKeySpec]) -> FsResult<()> {
    for (index, spec) in specs.iter().enumerate() {
        let position = index + 1;
        let rejected = |source| ExtOpenError::FscryptKey { position, source };
        // `from_bytes` reports in linux-fscrypt's own error type; routing it
        // through `ExtError` keeps one wording for every key failure.
        let key = FscryptMasterKey::from_bytes(spec.key())
            .map_err(|error| rejected(ExtError::from(error)))?;
        if let Some(descriptor) = spec.descriptor() {
            ext.add_fscrypt_v1_key(FscryptKeyDescriptor(descriptor), key)
                .map_err(rejected)?;
            debug!(
                key = position,
                descriptor = %FscryptKeyRef::Descriptor(descriptor),
                key_bytes = spec.key().len(),
                "registered a v1 fscrypt master key"
            );
        } else {
            let identifier = ext.add_fscrypt_v2_key(key).map_err(rejected)?;
            debug!(
                key = position,
                identifier = %FscryptKeyRef::Identifier(identifier.0),
                key_bytes = spec.key().len(),
                "registered a v2 fscrypt master key"
            );
        }
    }
    Ok(())
}

/// Everything the mount should say about this volume's encryption.
///
/// A census that cannot read a directory says less, it does not stop the
/// volume from being mounted. Returns an empty list for a
/// filesystem that was not formatted for fscrypt, and for one that was but
/// carries no encrypted directory the walk could reach.
///
/// # Errors
///
/// Returns an error if an allocation fails.
pub(super) fn notices<S: ReadAt>(
    ext: &Ext,
    reader: &mut Reader<'_, ReadCursor<'_, S>>,
) -> Result<Vec<String>, OutOfMemory> {
    if !ext.has_fscrypt() {
        return Ok(Vec::new());
    }
    let census = walk(ext, reader)?;
    if census.is_empty() {
        return Ok(Vec::new());
    }
    let registered = ext.fscrypt_v1_descriptors().count() + ext.fscrypt_v2_identifiers().count();
    census.into_notices(registered)
}

/// Walk the top of the tree collecting the distinct policies it carries.
///
/// Breadth-first, so the shallowest — and so most recognisable — paths are
/// the ones that end up as examples. An encrypted directory is recorded and
/// then *not* descended into: fscrypt policies are inherited, so everything
/// below it answers to the same key, and without that key its children's
/// names are ciphertext anyway.
fn walk<R: Read + Seek>(ext: &Ext, reader: &mut Reader<'_, R>) -> Result<KeyCensus, OutOfMemory> {
    let mut census = KeyCensus::default();
    let mut queue: VecDeque<(u32, String, usize)> = VecDeque::new();
    queue.try_reserve(1)?;
    queue.push_back((EXT4_ROOT_INO, try_to_string("/")?, 0));
    let mut visited = 0usize;

    while let Some((inum, path, depth)) = queue.pop_front() {
        if visited >= CENSUS_MAX_DIRECTORIES {
            debug!(
                limit = CENSUS_MAX_DIRECTORIES,
                "fscrypt key census stopped at its directory limit"
            );
            break;
        }
        visited += 1;

        let inode = match ext.inode(reader, inum) {
            Ok(inode) => inode,
            Err(error) => {
                check_memory(&error)?;
                debug!(inode = inum, %path, %error, "fscrypt census skipped an unreadable inode");
                continue;
            }
        };
        if !inode.is_directory() {
            continue;
        }
        let policy = match inode.fscrypt_policy(reader) {
            Ok(policy) => policy,
            Err(error) => {
                check_memory(&error)?;
                debug!(inode = inum, %path, %error, "fscrypt census could not read a policy");
                continue;
            }
        };
        if let Some(policy) = policy {
            let key = key_reference(&policy);
            debug!(inode = inum, %path, ?key, "fscrypt census found a policy");
            census.record(
                &policy,
                inode.is_casefolded(),
                key_registered(ext, &policy),
                path,
            )?;
            // Inherited below here: descending finds the same key.
            continue;
        }
        if depth == CENSUS_MAX_DEPTH {
            continue;
        }
        for (name, child) in child_directories(ext, reader, inum, &path)? {
            queue.try_reserve(1)?;
            queue.push_back((child, child_path(&path, &name)?, depth + 1));
        }
    }
    Ok(census)
}

/// The census goes on after damage, but not without memory.
fn check_memory(error: &ExtError) -> Result<(), OutOfMemory> {
    match error {
        ExtError::OutOfMemory => Err(OutOfMemory),
        _ => Ok(()),
    }
}

/// The child directories of `inum`, as `(name, inode)`.
///
/// Only reached for unencrypted directories, so the names are plaintext.
/// Every failure is a reason to report less, never to fail the mount.
fn child_directories<R: Read + Seek>(
    ext: &Ext,
    reader: &mut Reader<'_, R>,
    inum: u32,
    path: &str,
) -> Result<Vec<(String, u32)>, OutOfMemory> {
    /// The type byte every entry carries on a filesystem without the
    /// FILETYPE feature (ext2, and ext3 as originally formatted).
    const EXT4_FT_UNKNOWN: u8 = 0;

    let mut raw: Vec<(String, u32, u8)> = Vec::new();
    {
        let mut dir = ext.directory_at(inum);
        let mut iter = match dir.raw_entries(reader) {
            Ok(iter) => iter,
            Err(error) => {
                check_memory(&error)?;
                debug!(inode = inum, %path, %error, "fscrypt census could not list a directory");
                return Ok(Vec::new());
            }
        };
        loop {
            match iter.try_next(reader) {
                Ok(Some(entry)) => {
                    let name = entry.name_bytes();
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let name = try_lossy_string(name)?;
                    try_push(&mut raw, (name, entry.inode_number(), entry.file_type()))?;
                }
                Ok(None) => break,
                Err(error) => {
                    check_memory(&error)?;
                    debug!(inode = inum, %path, %error, "fscrypt census stopped mid-listing");
                    break;
                }
            }
        }
    }

    let mut directories = Vec::new();
    for (name, child, file_type) in raw {
        let is_directory = match file_type {
            EXT4_FT_DIR => true,
            // Without FILETYPE the byte is always zero, so the child inode
            // is the only way to know. One read per entry, and only on the
            // filesystems that have no other answer.
            EXT4_FT_UNKNOWN => match ext.inode(reader, child) {
                Ok(inode) => inode.is_directory(),
                Err(error) => {
                    check_memory(&error)?;
                    false
                }
            },
            _ => false,
        };
        if is_directory {
            try_push(&mut directories, (name, child))?;
        }
    }
    Ok(directories)
}

/// Whether one of the registered keys covers this policy.
fn key_registered(ext: &Ext, policy: &FscryptPolicy) -> bool {
    if let Some(descriptor) = policy.key_descriptor {
        return ext
            .fscrypt_v1_descriptors()
            .any(|registered| registered.0 == descriptor.0);
    }
    if let Some(identifier) = policy.key_identifier {
        return ext
            .fscrypt_v2_identifiers()
            .any(|registered| registered.0 == identifier.0);
    }
    false
}
