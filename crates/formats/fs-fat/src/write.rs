//! The write side of a FAT volume.
//!
//! [`FatWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `table` allocates and frees clusters in all copies of the FAT.
//! - `marks` owns the dirty bits and the `FSInfo` structure.
//! - `chain` is the data of one file: a list of clusters that can grow.
//! - `slots` walks over the 32-byte slots of a directory.
//! - `name` makes the short name and the slots of a new name.
//! - `directory` finds, adds and removes the entries of a directory.
//! - `file` reads and writes the data of open files.
//! - `tree` creates, removes and moves files and directories.
//!
//! # Order of the writes
//!
//! Each operation writes in an order that never gives one cluster to two
//! files. New clusters and data come before the entry that uses them, and an
//! entry goes before its clusters become free. A crash can leave clusters that
//! no entry uses. The dirty bits tell a checker to look for them.

use fsmnt_parser_core::open_files::OpenFiles;

use crate::error::{FatError, Result};
use crate::fat::Fat;
use crate::io::{Read, Seek, SeekFrom, Write};

mod chain;
mod directory;
mod file;
mod marks;
mod name;
mod slots;
mod table;
mod tree;

pub use file::FatHandle;
pub use tree::FatAttributeChange;

use file::Node;
use marks::Marks;
use table::Table;

/// Changes the files and directories of a FAT volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// While a `FatWriter` exists, nothing else can write to the volume. Another
/// reader sees the result of each finished operation.
#[derive(Debug)]
pub struct FatWriter {
    fat: Fat,
    table: Table,
    marks: Marks,
    /// The open files and directories.
    files: OpenFiles<Node>,
}

impl FatWriter {
    /// Opens the volume for changes. It counts the free clusters, so it reads
    /// one copy of the FAT. It writes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Fat::new`], and [`FatError::NotWritable`] if the
    /// layout is not safe to change.
    pub fn new<T: Read + Write + Seek>(fs: &mut T) -> Result<Self> {
        let fat = Fat::new(fs)?;
        check_layout(&fat, fs)?;
        let mut table = Table::new(&fat, fat.free_clusters(fs)?)?;
        let marks = Marks::read(&fat, &mut table, fs)?;
        Ok(Self {
            fat,
            table,
            marks,
            files: OpenFiles::new()?,
        })
    }

    /// The layout of the volume, for reads.
    #[must_use]
    pub fn fat(&self) -> &Fat {
        &self.fat
    }

    /// Whether the last writer did not close the volume, so it can have errors.
    ///
    /// Such a volume stays dirty, because only a checker can repair it.
    #[must_use]
    pub fn was_dirty(&self) -> bool {
        self.marks.was_dirty()
    }

    /// Returns the number of free clusters.
    ///
    /// This includes the clusters of removed files that no handle uses. The next
    /// change frees them.
    #[must_use]
    pub fn free_clusters(&self) -> u32 {
        let mut free = self.table.free_count();
        self.files.for_each(|node, is_open| {
            if !is_open {
                free += node.removed_clusters();
            }
        });
        free
    }

    /// Writes the `FSInfo` structure and flushes the source.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn flush<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        self.table.flush(fs)?;
        self.marks.write_info(&self.table, fs)?;
        fs.flush()?;
        Ok(())
    }

    /// Ends the changes: it frees the clusters of all removed files, and marks
    /// the volume as clean.
    ///
    /// The handles of removed files become invalid. The volume stays dirty if
    /// it was dirty before, or if a change failed in the middle.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn finish<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        self.free_removed(fs, true);
        self.flush(fs)?;
        self.marks.clear(&mut self.table, fs)?;
        fs.flush()?;
        Ok(())
    }

    /// Runs one operation that changes the volume.
    fn change<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut T,
        operation: impl FnOnce(&mut Self, &mut T) -> Result<R>,
    ) -> Result<R> {
        self.marks.set(&mut self.table, fs)?;
        self.free_removed(fs, false);
        let result = operation(self, fs);
        let result = match self.table.flush(fs) {
            Ok(()) => result,
            Err(error) => result.and(Err(error)),
        };
        // A failed write can leave an operation half done.
        if matches!(result, Err(FatError::Io(_))) {
            self.marks.keep_dirty();
        }
        result
    }

    /// Frees the clusters of the removed files without a handle, or of all
    /// removed files. The handles of a file without clusters are invalid.
    fn free_removed<T: Read + Write + Seek>(&mut self, fs: &mut T, all: bool) {
        let (table, marks) = (&mut self.table, &mut self.marks);
        self.files.retain(|node, is_open| {
            if !node.is_removed() || is_open && !all {
                return true;
            }
            if node.close().cut(table, fs, 0).is_err() {
                // The rest of the clusters is lost until a checker frees them.
                marks.keep_dirty();
            }
            false
        });
    }
}

/// Checks that all structures are in their places, so that a write to one of
/// them cannot change another one.
fn check_layout<T: Seek>(fat: &Fat, fs: &mut T) -> Result<()> {
    let refuse = |reason| Err(FatError::NotWritable { reason });
    if fat.fat_start_sector() == 0 {
        return refuse("it has no reserved sectors");
    }
    if fat.fat_count() == 0 {
        return refuse("it has no FAT");
    }
    if fat.total_clusters() == 0 {
        return refuse("it has no clusters");
    }
    let entries = u64::from(fat.total_clusters()) + 2;
    let table = entries * u64::from(fat.fat_type().entry_bits());
    if table.div_ceil(8) > u64::from(fat.sectors_per_fat()) * u64::from(fat.sector_size()) {
        return refuse("its FAT is too small for its clusters");
    }
    if fat.size() > fs.seek(SeekFrom::End(0))? {
        return refuse("it is larger than its source");
    }
    Ok(())
}

fn read_at<T: Read + Seek>(fs: &mut T, offset: u64, data: &mut [u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.read_exact(data)?)
}

fn write_at<T: Write + Seek>(fs: &mut T, offset: u64, data: &[u8]) -> Result<()> {
    fs.seek(SeekFrom::Start(offset))?;
    Ok(fs.write_all(data)?)
}

/// Fills a part of the volume with zeros.
fn write_zeros<T: Write + Seek>(fs: &mut T, offset: u64, mut length: u64) -> Result<()> {
    const ZEROS: &[u8] = &[0; 4096];
    fs.seek(SeekFrom::Start(offset))?;
    while length > 0 {
        let part = usize::try_from(length).map_or(ZEROS.len(), |length| length.min(ZEROS.len()));
        fs.write_all(&ZEROS[..part])?;
        length -= u64::try_from(part).map_err(|_| FatError::BpbOverflow)?;
    }
    Ok(())
}
