//! Deleted files, from what the volume and its journal still have.
//!
//! What Linux does with the inode of a deleted file depends on the driver:
//!
//! - The one of ext2 writes only the time of the deletion. The size and the block map stay,
//!   until another file gets the inode.
//! - The one of ext4, which most systems also use for ext2 and ext3, clears the size and the
//!   map. But the journal has copies of old blocks, until it writes over them. A copy of an
//!   inode is from the last transaction that changed it, or from one before. A change in
//!   the same transaction as the deletion, usually in its last 5 seconds, is not in a copy.
//!
//! The names come from the copies of directories, and from the unused parts of directories.
//! Linux clears these parts since version 5.13.

mod content;
mod journal;
mod names;
mod space;

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::error::ErrorKind;
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::{
    OutOfMemory, TryMap, sort_by, sort_by_key, try_push, try_to_vec, try_zeroed,
};

use crate::checksum::ChecksumState;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::file::positioned::ExtPositionedFile;
use crate::inode::scan::is_in_use;
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Progress, Read, Seek, SeekFrom};
use crate::time::ExtTimestamp;
use content::{Mapper, Runs};
pub(crate) use content::{Run, read_runs};
use journal::{Copy, Journal};
use names::DirectoryBlock;

/// Where the metadata of a deleted file comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletedEvidence {
    /// The inode, as it was at the deletion.
    Inode,
    /// An older copy of the inode, in the journal. The file can have changed between this
    /// copy and its deletion.
    Journal,
    /// Only a name, or an inode without its size and its map. A name alone does not tell
    /// whether the file is deleted. It can also have another name now.
    Name,
}

/// What happened to the blocks of a deleted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletedSpace {
    /// No other file is known to use them, or to have used them after the deletion.
    Free,
    /// Other files use some of them, or used them after the deletion.
    PartlyReused,
    /// Other files use all of them, or used them after the deletion.
    Reused,
    /// Nothing tells which blocks the file had.
    Unknown,
    /// A file uses the inode of a name that is not in its directory any more. It is another
    /// file, or the same one with another name. The volume does not tell which.
    InodeInUse,
}

/// A deleted file or directory.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExtDeletedFile {
    /// The number of its inode, or 0 if only the name is known.
    pub inode_number: u32,
    /// The transaction with the copy of the inode, or 0 if it is not from the journal.
    /// Two deleted files with content never have the same number and the same transaction.
    pub transaction: u32,
    /// The bytes of its path, with `/` between the names. It starts at the root, or after a
    /// directory that is not known. It is empty if the name is not known either.
    pub path: Vec<u8>,
    /// Whether the path starts after a directory that is not known.
    pub is_orphan: bool,
    /// Whether it is a directory.
    pub is_directory: bool,
    /// Its length in bytes. It is 0 if the length is not known.
    pub size: u64,
    /// The time of the last change of its content.
    pub modified: Option<ExtTimestamp>,
    /// The time of its deletion, if its inode still has it.
    pub deleted: Option<ExtTimestamp>,
    /// Where these values come from.
    pub evidence: DeletedEvidence,
    /// What happened to its blocks.
    pub space: DeletedSpace,
    content: Content,
}

/// What a read of a deleted file returns.
#[derive(Debug)]
enum Content {
    Runs(Vec<Run>),
    /// The record of an inode that has the content itself.
    Inline(Vec<u8>),
    Encrypted,
    /// Not all blocks are known, but the file had these.
    Unknown(Vec<Run>),
}

impl ExtDeletedFile {
    /// Opens the content that is now in the blocks of the file. See [`Self::space`].
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::NotFound`] if the blocks are not known,
    /// [`ExtError::EncryptedInode`] for an encrypted file, [`ExtError::IsADirectory`] for a
    /// directory, or an error if there is no memory.
    pub fn open(&self, ext: &Ext) -> Result<ExtPositionedFile> {
        let inode = self.inode_number;
        if self.is_directory {
            return Err(ExtError::IsADirectory { inode });
        }
        match &self.content {
            Content::Runs(runs) => {
                let runs = try_to_vec(runs)?.into_boxed_slice();
                Ok(ExtPositionedFile::runs(runs, self.size))
            }
            Content::Inline(record) => {
                let inode = ext.parse_inode(inode, record)?;
                Ok(inode.open_file()?.into_positioned())
            }
            Content::Encrypted => Err(ExtError::EncryptedInode { inode }),
            Content::Unknown(_) => Err(ExtError::NotFound),
        }
    }
}

/// The deleted files of a volume, from [`Ext::deleted_files`].
#[derive(Debug, Default)]
pub struct ExtDeletedFiles {
    files: Vec<ExtDeletedFile>,
}

impl ExtDeletedFiles {
    /// Returns the files in the order of their inodes.
    #[must_use]
    pub fn files(&self) -> &[ExtDeletedFile] {
        &self.files
    }

    /// Returns the file with an inode and a transaction.
    #[must_use]
    pub fn get(&self, inode_number: u32, transaction: u32) -> Option<&ExtDeletedFile> {
        let start = self
            .files
            .partition_point(|file| file.inode_number < inode_number);
        self.files[start..]
            .iter()
            .take_while(|file| file.inode_number == inode_number)
            .find(|file| file.transaction == transaction)
    }
}

impl Ext {
    /// Finds the deleted files and directories.
    ///
    /// `source_length` is the number of bytes that the source of the volume has. `progress`
    /// gets the number of inodes that are done, and all inodes.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::Cancelled`] if `progress` cancels, or an error if there is no
    /// memory. Damaged parts are not an error, but their files are not in the list.
    pub fn deleted_files<T: Read + Seek>(
        &self,
        fs: &mut T,
        source_length: u64,
        progress: &mut dyn Progress,
    ) -> Result<ExtDeletedFiles> {
        let mut journal = Journal::read(self, fs)?;
        let mut found = Found::default();
        self.find_in_tables(fs, source_length, progress, &mut journal, &mut found)?;
        self.find_in_journal(fs, &mut journal, &mut found)?;

        let mut lost = Vec::new();
        for (key, state) in found.lost.into_sorted() {
            try_push(&mut lost, Lost { key, state })?;
        }
        let mut mapper = Mapper {
            ext: self,
            fs,
            journal: &mut journal,
            budget: found.budget,
        };
        let mut contents = Vec::new();
        for (index, lost) in lost.iter_mut().enumerate() {
            let content = lost.content(&mut mapper, source_length)?;
            if let (true, Content::Runs(runs)) = (lost.state.is_directory, &content) {
                let directory = Directory::Lost(index);
                add_directory(
                    &mut found.directories,
                    runs,
                    directory,
                    lost.state.is_indexed,
                )?;
            }
            try_push(&mut contents, content)?;
        }
        let spaces = space::check(self, fs, &journal, &lost, &contents)?;
        let names = names::find(
            self,
            fs,
            &mut journal,
            &lost,
            found.directories,
            &found.owners,
        )?;

        let mut files = Vec::new();
        for (index, (lost, content)) in lost.iter().zip(contents).enumerate() {
            let (path, is_orphan) = names.path(index)?;
            // Nothing tells more than that the inode was in use at some time.
            if path.is_empty() && lost.state.source == Source::None {
                continue;
            }
            let file = lost.describe(&journal, content, spaces[index], path, is_orphan);
            try_push(&mut files, file)?;
        }
        for (inode_number, path, is_orphan) in names.into_others()? {
            let file = ExtDeletedFile {
                inode_number,
                transaction: 0,
                path,
                is_orphan,
                is_directory: false,
                size: 0,
                modified: None,
                deleted: None,
                evidence: DeletedEvidence::Name,
                space: if inode_number == 0 {
                    DeletedSpace::Unknown
                } else {
                    DeletedSpace::InodeInUse
                },
                content: Content::Unknown(Vec::new()),
            };
            try_push(&mut files, file)?;
        }
        sort_by(&mut files, |left, right| {
            let key = |file: &ExtDeletedFile| (file.inode_number, file.transaction);
            key(left)
                .cmp(&key(right))
                .then_with(|| left.path.cmp(&right.path))
        });
        Ok(ExtDeletedFiles { files })
    }
}

/// What makes two states of an inode the same file: the number, the generation and the time
/// of the creation. Small inodes do not have this time, and some tools write no generation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    number: u32,
    generation: u32,
    created: u32,
}

impl Key {
    fn of(number: u32, record: &[u8]) -> Self {
        const CREATED: usize = 0x90;
        // `i_extra_isize` counts from the byte 128.
        let extra = record.get(128..130).map_or(0, |bytes| le_u16(bytes, 0));
        let has_time = extra >= 20 && record.len() >= CREATED + 4;
        Self {
            number,
            generation: le_u32(record, 0x64),
            created: if has_time { le_u32(record, CREATED) } else { 0 },
        }
    }
}

/// Where the best state of a file is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Source {
    /// In the inode table.
    Table,
    /// In the journal.
    Journal(Copy),
    /// Nothing but the fact that the file was there.
    None,
}

impl PartialEq for Copy {
    fn eq(&self, other: &Self) -> bool {
        (self.block, self.order) == (other.block, other.order)
    }
}

impl Eq for Copy {}

/// What is known about a file that is not there any more.
#[derive(Clone, Copy, Debug)]
struct State {
    source: Source,
    is_directory: bool,
    is_indexed: bool,
    size: u64,
    modified: Option<ExtTimestamp>,
    /// The time of the deletion in the inode table, or 0.
    deleted: u32,
    /// Whether the file still has its blocks, because the system stopped before it could
    /// free them.
    has_blocks: bool,
    /// The age of the first and of the best copy of the inode.
    first: u32,
    last: u32,
}

/// A file that is not there any more.
struct Lost {
    key: Key,
    state: State,
}

/// The state of a deleted inode in its table has no age. It is the last state.
const LAST: u32 = u32::MAX;

/// A directory that has names.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Directory {
    /// The number of its inode.
    Live(u32),
    /// The index of the file that is not there any more.
    Lost(usize),
}

#[derive(Default)]
struct Found {
    lost: TryMap<Key, State>,
    /// The blocks of all directories.
    directories: Vec<DirectoryBlock>,
    /// For an inode that has a new file, the age of its first copy.
    owners: TryMap<u32, u32>,
    budget: u64,
}

/// Adds the blocks of a directory.
fn add_directory(
    blocks: &mut Vec<DirectoryBlock>,
    runs: &[Run],
    directory: Directory,
    is_indexed: bool,
) -> Result<(), OutOfMemory> {
    for run in runs.iter().filter(|run| !run.is_unwritten) {
        for step in 0..run.length {
            let block = DirectoryBlock {
                block: run.physical + u64::from(step),
                is_first: run.logical + step == 0,
                directory,
                is_indexed,
            };
            try_push(blocks, block)?;
        }
    }
    Ok(())
}

/// Whether a record is of a regular file or of a directory.
fn is_file(record: &[u8]) -> bool {
    matches!(le_u16(record, 0) & 0xF000, 0x4000 | 0x8000)
}

fn size_of(record: &[u8]) -> u64 {
    u64::from(le_u32(record, 4)) | u64::from(le_u32(record, 0x6C)) << 32
}

impl State {
    fn new(inode: &ExtInode<'_>, source: Source, order: u32) -> Self {
        Self {
            source,
            is_directory: inode.is_directory(),
            is_indexed: inode.flags().contains(InodeFlags::INDEX_FL),
            size: inode.size(),
            modified: Some(inode.mtime()),
            deleted: 0,
            has_blocks: false,
            first: order,
            last: order,
        }
    }
}

impl Ext {
    /// Whether an inode can be one of a user.
    fn is_of_user(&self, inode: &ExtInode<'_>) -> bool {
        inode.inode_number() >= self.first_inode
            && self.system_inode_name(inode.inode_number()).is_none()
            && !inode.is_ea_inode()
            && inode.checksum_state() != ChecksumState::Invalid
    }

    /// Goes through the inode tables. They have the directories, the deleted inodes, and
    /// all values of the ones that the driver of ext2 deleted.
    fn find_in_tables<'e, T: Read + Seek>(
        &'e self,
        fs: &mut T,
        source_length: u64,
        progress: &mut dyn Progress,
        journal: &mut Journal<'e>,
        found: &mut Found,
    ) -> Result<()> {
        // Two files cannot have the same block.
        let readable = (source_length / u64::from(self.block_size)).min(self.blocks_count);
        let mut budget = readable.saturating_mul(2).saturating_add(4096);
        self.inode_scan(source_length)?
            .for_each_record(fs, progress, |fs, number, record| {
                let is_used = is_in_use(record);
                let is_directory = le_u16(record, 0) & 0xF000 == 0x4000;
                if !is_file(record) || (is_used && !is_directory) {
                    return Ok(());
                }
                let Some(inode) = unless_damaged(self.parse_inode(number, record))? else {
                    return Ok(());
                };
                if is_used {
                    // An encrypted directory has names that nobody can read.
                    if !inode.maps_blocks() || inode.is_encrypted() {
                        return Ok(());
                    }
                    let mut mapper = Mapper {
                        ext: self,
                        fs,
                        journal,
                        budget,
                    };
                    let runs = mapper.current_runs(&inode)?;
                    budget = mapper.budget;
                    let is_indexed = inode.flags().contains(InodeFlags::INDEX_FL);
                    let directory = Directory::Live(number);
                    return Ok(add_directory(
                        &mut found.directories,
                        &runs,
                        directory,
                        is_indexed,
                    )?);
                }
                if !self.is_of_user(&inode) {
                    return Ok(());
                }
                let has_content = inode.size() != 0;
                let source = if has_content {
                    Source::Table
                } else {
                    Source::None
                };
                let deleted = le_u32(record, 0x14);
                let state = State {
                    deleted,
                    // The list of the files to delete after a crash has the number of the
                    // next one in place of the time.
                    has_blocks: has_content && deleted <= self.inodes_count,
                    modified: has_content.then(|| inode.mtime()),
                    first: if has_content { 0 } else { LAST },
                    ..State::new(&inode, source, LAST)
                };
                found.lost.insert(Key::of(number, record), state)?;
                Ok(())
            })?;
        found.budget = budget;
        Ok(())
    }

    /// Goes through the copies of the inode tables.
    fn find_in_journal<'e, T: Read + Seek>(
        &'e self,
        fs: &mut T,
        journal: &mut Journal<'e>,
        found: &mut Found,
    ) -> Result<()> {
        let tables = self.tables()?;
        let record_length = usize::from(self.inode_size);
        let mut old = try_zeroed(self.block_size as usize)?;
        let mut current = try_zeroed(self.block_size as usize)?;
        let mut current_block = None;
        // The files that are still there, with the age of their first copy.
        let mut live = TryMap::<Key, u32>::new();
        for index in 0..journal.copies().len() {
            let copy = journal.copies()[index];
            let Some(first_number) = self.first_inode_in(&tables, copy.block) else {
                continue;
            };
            if current_block != Some(copy.block) {
                found.add_owners(&live)?;
                live = TryMap::new();
                let read = fs
                    .seek(SeekFrom::Start(copy.block * u64::from(self.block_size)))
                    .and_then(|_| fs.read_exact(&mut current));
                if unless_damaged(read.map_err(Into::into))?.is_none() {
                    current.fill(0);
                }
                current_block = Some(copy.block);
            }
            if !journal.read_copy(fs, copy, &mut old)? {
                continue;
            }
            let records = old.chunks_exact(record_length);
            let records = records.zip(current.chunks_exact(record_length));
            for (number, (record, now)) in (first_number..).zip(records) {
                if !is_file(record) {
                    continue;
                }
                let key = Key::of(number, record);
                if is_in_use(now) && Key::of(number, now) == key {
                    if !live.contains_key(&key) {
                        live.insert(key, copy.order)?;
                    }
                    continue;
                }
                // Without a name, a file only has its content until the driver clears it.
                let links = le_u16(record, 0x1A);
                if links == 0 && size_of(record) == 0 {
                    continue;
                }
                let Some(inode) = unless_damaged(self.parse_inode(number, record))? else {
                    continue;
                };
                if self.is_of_user(&inode) {
                    found.add_copy(key, &inode, copy)?;
                }
            }
        }
        found.add_owners(&live)
    }

    /// Returns the start of the inode table of each group, in the order of the blocks.
    fn tables(&self) -> Result<Vec<(Range<u64>, u32)>> {
        let in_block = self.block_size / u32::from(self.inode_size);
        let length = u64::from(self.inodes_per_group.div_ceil(in_block));
        let mut tables = Vec::new();
        for (group, descriptor) in (0_u32..).zip(&self.group_descs) {
            let Some(before) = group.checked_mul(self.inodes_per_group) else {
                break;
            };
            let start = descriptor.inode_table;
            try_push(
                &mut tables,
                (start..start.saturating_add(length), before + 1),
            )?;
        }
        sort_by_key(&mut tables, |(blocks, _)| blocks.start);
        Ok(tables)
    }

    /// Returns the number of the first inode in a block of an inode table.
    fn first_inode_in(&self, tables: &[(Range<u64>, u32)], block: u64) -> Option<u32> {
        let after = tables.partition_point(|(blocks, _)| blocks.start <= block);
        let (blocks, first) = tables[..after].last()?;
        let in_block = self.block_size / u32::from(self.inode_size);
        let before = u32::try_from(block - blocks.start).ok()?;
        let number = first.checked_add(before.checked_mul(in_block)?)?;
        (blocks.contains(&block) && number <= self.inodes_count).then_some(number)
    }
}

impl Found {
    /// Adds a copy of an inode, after all older ones.
    fn add_copy(&mut self, key: Key, inode: &ExtInode<'_>, copy: Copy) -> Result<()> {
        let mut state = State::new(inode, Source::Journal(copy), copy.order);
        if let Some(known) = self.lost.get_mut(&key) {
            // The inode table can have the last state.
            if known.source == Source::Table {
                known.first = known.first.min(copy.order);
                return Ok(());
            }
            state.first = known.first.min(copy.order);
            state.deleted = known.deleted;
            *known = state;
            return Ok(());
        }
        self.lost.insert(key, state)?;
        Ok(())
    }

    /// Notes which inodes of deleted files have a new owner.
    fn add_owners(&mut self, live: &TryMap<Key, u32>) -> Result<()> {
        for key in live.keys() {
            if let Some(order) = live.get(key) {
                self.owners.insert(key.number, *order)?;
            }
        }
        Ok(())
    }
}

impl Lost {
    /// Finds the content.
    fn content<T: Read + Seek>(
        &self,
        mapper: &mut Mapper<'_, '_, T>,
        source_length: u64,
    ) -> Result<Content> {
        let ext = mapper.ext;
        let length = usize::from(ext.inode_size);
        let index = (self.key.number - 1) % ext.inodes_per_group;
        let group = (self.key.number - 1) / ext.inodes_per_group;
        let mut block = try_zeroed(ext.block_size as usize)?;
        let record = match self.state.source {
            Source::None => return Ok(Content::Unknown(Vec::new())),
            Source::Table => {
                let Ok(offset) = ext.inode_offset(group, index) else {
                    return Ok(Content::Unknown(Vec::new()));
                };
                if offset.saturating_add(length as u64) > source_length {
                    return Ok(Content::Unknown(Vec::new()));
                }
                let record = &mut block[..length];
                let read = mapper
                    .fs
                    .seek(SeekFrom::Start(offset))
                    .and_then(|_| mapper.fs.read_exact(record));
                if unless_damaged(read.map_err(Into::into))?.is_none() {
                    return Ok(Content::Unknown(Vec::new()));
                }
                record
            }
            Source::Journal(copy) => {
                if !mapper.journal.read_copy(mapper.fs, copy, &mut block)? {
                    return Ok(Content::Unknown(Vec::new()));
                }
                let in_block = ext.block_size as usize / length;
                let start = index as usize % in_block * length;
                &mut block[start..start + length]
            }
        };
        let Some(inode) = unless_damaged(ext.parse_inode(self.key.number, record))? else {
            return Ok(Content::Unknown(Vec::new()));
        };
        if inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
            let is_readable = self.state.is_directory || inode.open_file().is_ok();
            return Ok(if is_readable {
                Content::Inline(try_to_vec(record)?)
            } else {
                Content::Unknown(Vec::new())
            });
        }
        if inode.is_encrypted() && !self.state.is_directory {
            return Ok(Content::Encrypted);
        }
        let runs = mapper.runs(&inode, self.state.last)?;
        Ok(match runs {
            Runs::Complete(runs) => Content::Runs(runs),
            Runs::Partial(runs) => Content::Unknown(runs),
        })
    }

    fn describe(
        &self,
        journal: &Journal<'_>,
        content: Content,
        space: DeletedSpace,
        path: Vec<u8>,
        is_orphan: bool,
    ) -> ExtDeletedFile {
        let state = &self.state;
        let (transaction, evidence) = match state.source {
            Source::Table => (0, DeletedEvidence::Inode),
            Source::Journal(copy) => (journal.sequence(copy.order), DeletedEvidence::Journal),
            Source::None => (0, DeletedEvidence::Name),
        };
        ExtDeletedFile {
            inode_number: self.key.number,
            transaction,
            path,
            is_orphan,
            is_directory: state.is_directory,
            size: state.size,
            modified: state.modified,
            deleted: (state.deleted != 0 && !state.has_blocks).then(|| ExtTimestamp {
                seconds: state.deleted.into(),
                nanoseconds: 0,
            }),
            evidence,
            space,
            content,
        }
    }
}

/// Returns `None` for an error that only says that a part of the volume is damaged.
fn unless_damaged<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(ExtError::OutOfMemory) => Err(ExtError::OutOfMemory),
        Err(ExtError::Io(error)) if io_error_kind(&error) == ErrorKind::OutOfMemory => {
            Err(ExtError::OutOfMemory)
        }
        Err(_) => Ok(None),
    }
}
