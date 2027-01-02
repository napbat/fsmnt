//! Reads the blocks of many directories in the order of the disk.

mod map;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

use super::{
    DirIterCrypto, ExtDirectory, build_inline_dirent_buf, decrypt_name_into_buf,
    extract_dirhash_trailer,
};
use fsmnt_parser_core::memory::{try_box, try_collect, try_push, try_zeroed};

use crate::ExtRawDirEntry;
use crate::directory::{BlockOwner, DirEntryInfo, parse_next_entry, verify_block};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Progress, Read, Seek, SeekFrom};
use map::{Mapper, Run};

/// What the scan keeps of the inode of a directory.
struct Directory {
    owner: BlockOwner,
    size: u64,
    /// `None` for names that are not encrypted.
    crypto: Option<Box<DirIterCrypto>>,
    /// Whether a part of its content could not be read.
    is_damaged: bool,
}

/// Collects directories, to read them all together.
///
/// A listing of each directory costs at least one random read for each. To
/// read the blocks of all directories in the order of the disk is much faster.
///
/// [`add`](Self::add) each directory, and then [`locate`](Self::locate) their
/// blocks.
pub struct DirectoryScan<'e> {
    ext: &'e Ext,
    directories: Vec<Directory>,
    /// The directories that need a read before the scan: for the blocks of
    /// their extent tree or block map, or for their encryption policy.
    waiting: Vec<(usize, ExtInode<'e>)>,
    /// The entries of the directories without blocks.
    inline: Vec<(usize, Vec<u8>)>,
    mapper: Mapper,
}

impl core::fmt::Debug for DirectoryScan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectoryScan")
            .field("directories", &self.directories.len())
            .finish_non_exhaustive()
    }
}

impl<'e> DirectoryScan<'e> {
    /// Adds the directory `inode`. An inode of another kind has no effect.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn add(&mut self, inode: ExtInode<'e>) -> Result<()> {
        if !inode.is_directory() {
            return Ok(());
        }
        let index = self.directories.len();
        let flags = inode.flags();
        let is_encrypted = flags.contains(InodeFlags::ENCRYPT_FL);
        let is_inline = flags.contains(InodeFlags::INLINE_DATA_FL);
        let mut directory = Directory {
            owner: BlockOwner {
                inode: inode.inode_number(),
                generation: inode.generation(),
                flags,
            },
            size: inode.size(),
            crypto: None,
            // The kernel writes no directory with one of these combinations.
            is_damaged: inode.is_ea_inode() || (is_encrypted && is_inline),
        };
        if directory.is_damaged {
            // It counts, but there is nothing to read.
        } else if is_inline {
            match unless_damaged(build_inline_dirent_buf(&inode))? {
                Some(entries) => try_push(&mut self.inline, (index, entries))?,
                None => directory.is_damaged = true,
            }
        } else if is_encrypted || Mapper::needs_reads(&inode) {
            try_push(&mut self.waiting, (index, inode))?;
        } else {
            // The inode itself has the addresses, so there is nothing to read.
            let mut no_source = crate::io::Cursor::new(&[][..]);
            let blocks = self.mapper.add(self.ext, &mut no_source, &inode, index);
            directory.is_damaged = unless_damaged(blocks)?.is_none();
        }
        try_push(&mut self.directories, directory)?;
        Ok(())
    }

    /// Finds the blocks of the directories.
    ///
    /// This needs a few reads, because the addresses of a large directory are
    /// not all in its inode.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn locate<T: Read + Seek>(mut self, fs: &mut T) -> Result<DirectoryBlocks<'e>> {
        for (index, inode) in self.waiting {
            let directory = &mut self.directories[index];
            if inode.is_encrypted() {
                let Some(crypto) = unless_damaged(name_crypto(self.ext, fs, &inode))? else {
                    directory.is_damaged = true;
                    continue;
                };
                directory.crypto = Some(try_box(crypto)?);
            }
            let blocks = self.mapper.add(self.ext, fs, &inode, index);
            directory.is_damaged |= unless_damaged(blocks)?.is_none();
        }
        Ok(DirectoryBlocks {
            ext: self.ext,
            directories: self.directories,
            inline: self.inline,
            runs: self.mapper.into_runs(),
        })
    }
}

/// Returns `None` for an error that only says that the volume is damaged.
fn unless_damaged<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(ExtError::OutOfMemory) => Err(ExtError::OutOfMemory),
        Err(_) => Ok(None),
    }
}

/// How to present the names of an encrypted directory: decrypted, or in the
/// no-key form of the kernel if no key is registered.
fn name_crypto<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    inode: &ExtInode<'_>,
) -> Result<DirIterCrypto> {
    match ext
        .directory_at(inode.inode_number())
        .resolve_crypto_default(fs, inode)
    {
        #[cfg(feature = "fscrypt")]
        Err(ExtError::MissingFscryptKey { .. }) => Ok(ExtDirectory::resolve_crypto_raw(inode)),
        result => result,
    }
}

/// A name from a [`DirectoryBlocks::for_each`].
#[derive(Debug, Clone, Copy)]
pub struct ScannedEntry<'a> {
    /// Inode number of the directory that holds the name.
    pub directory: u32,
    /// The bytes of the name. An encrypted name is in plaintext, or in the
    /// no-key form of the kernel if its key is not registered.
    pub name: &'a [u8],
    /// Inode number of the file that the name refers to.
    pub inode_number: u32,
    /// The `file_type` byte, see [`ExtRawDirEntry::file_type`].
    pub file_type: u8,
}

/// The blocks of the directories of a [`DirectoryScan`].
pub struct DirectoryBlocks<'e> {
    ext: &'e Ext,
    directories: Vec<Directory>,
    inline: Vec<(usize, Vec<u8>)>,
    runs: Vec<Run>,
}

impl core::fmt::Debug for DirectoryBlocks<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectoryBlocks")
            .field("directories", &self.directories.len())
            .field("runs", &self.runs.len())
            .finish_non_exhaustive()
    }
}

impl DirectoryBlocks<'_> {
    /// The parts of the source that [`for_each`](Self::for_each) reads, in its
    /// order.
    pub fn ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let block_size = u64::from(self.ext.block_size);
        self.runs.iter().map(move |run| {
            let start = run.physical * block_size;
            start..start + u64::from(run.length) * block_size
        })
    }

    /// Calls `visit` with each name of each directory, without `.` and `..`.
    ///
    /// The names of one directory come in the order of its blocks on the disk,
    /// and the names of other directories can be between them.
    ///
    /// `progress` gets the number of blocks that are done, and all blocks. It
    /// returns `false` to cancel.
    ///
    /// Returns the inode numbers of the directories whose content is not
    /// complete, because a part is damaged or could not be read.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::Cancelled`] if `progress` cancels, or an error if an
    /// allocation fails.
    pub fn for_each<T: Read + Seek>(
        mut self,
        fs: &mut T,
        progress: &mut dyn Progress,
        mut visit: impl FnMut(ScannedEntry<'_>),
    ) -> Result<Vec<u32>> {
        let has_filetype = self.ext.has_filetype();
        let mut names = Names::default();
        for (index, entries) in &self.inline {
            let directory = &mut self.directories[*index];
            let result = names.visit(directory, has_filetype, entries, &mut visit);
            directory.is_damaged |= unless_damaged(result)?.is_none();
        }

        let block_size = u64::from(self.ext.block_size);
        let total = self.runs.iter().map(|run| u64::from(run.length)).sum();
        let mut done = 0;
        let mut block = try_zeroed(self.ext.block_size as usize)?;
        for run in &self.runs {
            let directory = &mut self.directories[run.directory];
            for step in 0..run.length {
                if !progress.report(done, total) {
                    return Err(ExtError::Cancelled);
                }
                done += 1;
                let offset = (run.physical + u64::from(step)) * block_size;
                let before = (u64::from(run.logical) + u64::from(step)) * block_size;
                let length = usize::try_from(directory.size.saturating_sub(before))
                    .map_or(block.len(), |rest| rest.min(block.len()));
                let result = fs
                    .seek(SeekFrom::Start(offset))
                    .and_then(|_| fs.read_exact(&mut block))
                    .map_err(ExtError::from)
                    .and_then(|()| verify_block(self.ext, directory.owner, before, &block))
                    .and_then(|()| {
                        names.visit(directory, has_filetype, &block[..length], &mut visit)
                    });
                directory.is_damaged |= unless_damaged(result)?.is_none();
            }
        }
        if !progress.report(done, total) {
            return Err(ExtError::Cancelled);
        }
        let damaged = self
            .directories
            .iter()
            .filter(|directory| directory.is_damaged);
        Ok(try_collect(damaged.map(|directory| directory.owner.inode))?)
    }
}

/// Presents the names of directory entries.
#[derive(Default)]
struct Names {
    /// Holds a decrypted name.
    buffer: Vec<u8>,
}

impl Names {
    /// Visits the names in `entries`, until the end or the first damage.
    fn visit(
        &mut self,
        directory: &Directory,
        has_filetype: bool,
        entries: &[u8],
        visit: &mut impl FnMut(ScannedEntry<'_>),
    ) -> Result<()> {
        let mut offset = 0;
        let number = directory.owner.inode;
        while let Some(info) = parse_next_entry(entries, offset, has_filetype, number)? {
            offset = info.next_offset;
            visit(ScannedEntry {
                directory: number,
                name: self.name(directory, entries, &info)?,
                inode_number: info.inode,
                file_type: info.file_type,
            });
        }
        Ok(())
    }

    fn name<'a>(
        &'a mut self,
        directory: &Directory,
        entries: &'a [u8],
        info: &DirEntryInfo,
    ) -> Result<&'a [u8]> {
        let on_disk = &entries[info.name_start..info.name_end];
        let Some(crypto) = &directory.crypto else {
            return Ok(on_disk);
        };
        if crypto.filenames_cipher.is_some() {
            decrypt_name_into_buf(crypto, on_disk, &mut self.buffer)?;
        } else {
            let dirhash = if crypto.hash_in_dirent {
                extract_dirhash_trailer(
                    entries,
                    info.name_start,
                    info.name_end,
                    info.next_offset,
                    directory.owner.inode,
                )?
            } else {
                [0, 0]
            };
            self.buffer = ExtRawDirEntry {
                name: on_disk,
                inode_number: info.inode,
                file_type: info.file_type,
                encrypted: crypto.is_encrypted,
                dirhash,
                offset: info.name_start as u64,
            }
            .name_nokey_encoded()?;
        }
        Ok(&self.buffer)
    }
}

impl Ext {
    /// Prepares a scan of directories.
    ///
    /// `source_length` is the number of bytes that the source of the volume
    /// has. Two directories cannot have the same block, so it limits the scan
    /// if the volume is damaged.
    #[must_use]
    pub fn directory_scan(&self, source_length: u64) -> DirectoryScan<'_> {
        DirectoryScan {
            ext: self,
            directories: Vec::new(),
            waiting: Vec::new(),
            inline: Vec::new(),
            mapper: Mapper::new(source_length / u64::from(self.block_size)),
        }
    }
}

#[cfg(test)]
mod tests;
