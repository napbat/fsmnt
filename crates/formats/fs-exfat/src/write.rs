//! The write side of an exFAT volume.
//!
//! [`ExFatWriter`] changes files and directories. It does not own the source of
//! the volume: each method gets it, as in the reader.
//!
//! - `bitmap` allocates and frees clusters.
//! - `table` links the clusters of a stream that is not contiguous.
//! - `marks` owns the dirty flag and the share of clusters in use.
//! - `stream` is the data of one file: a list of clusters that can grow.
//! - `set` makes and changes entry sets, with their checksum and name hash.
//! - `slots` walks over the entry sets of a directory.
//! - `directory` finds, adds and removes the entry sets of a directory.
//! - `file` reads and writes the data of open files.
//! - `tree` creates, removes and moves files and directories.
//!
//! # Order of the writes
//!
//! Each operation writes in an order that never gives one cluster to two
//! files. The bitmap gets new clusters first, then the FAT and the data, and
//! then the entry set that uses them. An entry set goes before its clusters
//! become free. A crash can leave clusters that no entry set uses. The dirty
//! flag tells a checker to look for them.
//!
//! One write changes the file entry and the stream entry together, because
//! their checksum covers both. So they are never in two sectors.

use fsmnt_parser_core::open_files::OpenFiles;

use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, SeekFrom, Write};

mod bitmap;
mod directory;
mod file;
mod marks;
mod set;
mod slots;
mod stream;
mod table;
mod tree;

pub use file::ExFatHandle;
pub use tree::ExFatAttributeChange;

use bitmap::Bitmap;
use file::Node;
use marks::Marks;
use stream::{Space, Stream};

/// Changes the files and directories of an exFAT volume.
///
/// Call [`finish`](Self::finish) at the end. It marks the volume as clean.
///
/// While an `ExFatWriter` exists, nothing else can write to the volume. Another
/// reader sees the result of each finished operation.
#[derive(Debug)]
pub struct ExFatWriter {
    exfat: ExFat,
    space: Space,
    /// The clusters of the root directory, which has no entry set.
    root: Stream,
    marks: Marks,
    /// The open files and directories.
    files: OpenFiles<Node>,
}

impl ExFatWriter {
    /// Opens the volume for changes. It writes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`ExFat::new`] and [`ExFat::load_metadata`], and
    /// [`ExFatError::NotWritable`] if the layout is not safe to change. This
    /// includes a volume with two FATs, which `TexFAT` uses.
    pub fn new<T: Read + Write + Seek>(fs: &mut T) -> Result<Self> {
        let mut exfat = ExFat::new(fs)?;
        check_layout(&exfat, fs)?;
        exfat.load_metadata(fs)?;
        let system = exfat.system_files().ok_or(ExFatError::MetadataNotLoaded)?;
        let bitmap = Bitmap::open(&exfat, fs, system.bitmap.0)?;
        let mut space = Space::new(&exfat, bitmap)?;
        // A system file in free clusters would get the data of another file.
        for (first, size) in [system.bitmap, system.upcase_table] {
            let count = space.clusters_for(size)?;
            Stream::new(first, count, false).check(&mut space, fs)?;
        }
        let root = Stream::whole_chain(&mut space, fs, exfat.root_directory_cluster())?;
        Ok(Self {
            marks: Marks::new(&exfat),
            exfat,
            space,
            root,
            files: OpenFiles::new()?,
        })
    }

    /// The layout of the volume, for reads. Its bitmap is the one from the
    /// start.
    #[must_use]
    pub fn exfat(&self) -> &ExFat {
        &self.exfat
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
        let mut free = self.space.bitmap.free_count();
        self.files.for_each(|node, is_open| {
            if !is_open {
                free += node.removed_clusters();
            }
        });
        free
    }

    /// Writes the share of clusters in use and flushes the source.
    ///
    /// # Errors
    ///
    /// Returns an error if a write fails.
    pub fn flush<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        self.space.flush(fs)?;
        self.marks.write_percent(&self.space.bitmap, fs)?;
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
        self.marks.clear(fs)?;
        fs.flush()?;
        Ok(())
    }

    /// Runs one operation that changes the volume.
    fn change<T: Read + Write + Seek, R>(
        &mut self,
        fs: &mut T,
        operation: impl FnOnce(&mut Self, &mut T) -> Result<R>,
    ) -> Result<R> {
        self.marks.set(fs)?;
        self.free_removed(fs, false);
        let result = operation(self, fs);
        let result = match self.space.flush(fs) {
            Ok(()) => result,
            Err(error) => result.and(Err(error)),
        };
        // A failed write can leave an operation half done.
        if matches!(result, Err(ExFatError::Io(_))) {
            self.marks.keep_dirty();
        }
        result
    }

    /// Frees the clusters of the removed files without a handle, or of all
    /// removed files. The handles of a file without clusters are invalid.
    fn free_removed<T: Read + Write + Seek>(&mut self, fs: &mut T, all: bool) {
        let (space, marks) = (&mut self.space, &mut self.marks);
        self.files.retain(|node, is_open| {
            if !node.is_removed() || is_open && !all {
                return true;
            }
            if node.close().cut(space, fs, 0).is_err() {
                // The rest of the clusters is lost until a checker frees them.
                marks.keep_dirty();
            }
            false
        });
    }
}

/// Checks that all structures are in their places, so that a write to one of
/// them cannot change another one.
fn check_layout<T: Seek>(exfat: &ExFat, fs: &mut T) -> Result<()> {
    /// The main and the backup boot region.
    const BOOT_SECTORS: u64 = 24;

    let refuse = |reason| Err(ExFatError::NotWritable { reason });
    if exfat.used_backup_boot_sector() || !exfat.boot_checksum_valid() {
        return refuse("its boot region is damaged");
    }
    if exfat.number_of_fats() != 1 {
        return refuse("it has two FATs");
    }
    if exfat.cluster_count() == 0 || exfat.cluster_count() > u32::MAX - 10 {
        return refuse("its number of clusters is invalid");
    }
    if exfat.fat_offset() < BOOT_SECTORS * u64::from(exfat.bytes_per_sector()) {
        return refuse("its FAT is in the boot region");
    }
    if exfat.fat_length_bytes() < (u64::from(exfat.cluster_count()) + 2) * 4 {
        return refuse("its FAT is too small for its clusters");
    }
    if exfat.fat_offset() + exfat.fat_length_bytes() > exfat.cluster_heap_offset() {
        return refuse("its FAT is in its clusters");
    }
    let clusters = u64::from(exfat.cluster_count()) * u64::from(exfat.cluster_size());
    let end = exfat.cluster_heap_offset() + clusters;
    if end > fs.seek(SeekFrom::End(0))? {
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
        length -= u64::try_from(part).map_err(|_| ExFatError::FileTooLarge)?;
    }
    Ok(())
}
