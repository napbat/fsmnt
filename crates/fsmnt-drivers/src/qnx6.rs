//! QNX6 Power-Safe adapter over the `fs-qnx6` parser.

use std::path::Path;

use chrono::{DateTime, Utc};
use fs_qnx6::{Qnx6, Qnx6Error, Qnx6Inode};
use fsmnt_device::{DetectedBootSector, DeviceReader};
use fsmnt_driver_api::FilesystemDriver;
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, normalize_path,
};
use tracing::debug;

use crate::adapter::{PathCache, found, found_and, read_link_target, string_from_bytes};
use crate::identity;

/// Map a parser error onto the mount abstraction's semantic error variants.
fn map_qnx6_error(error: Qnx6Error, path: &str) -> FsError {
    match error {
        Qnx6Error::NotFound => FsError::NotFound(path.to_string()),
        Qnx6Error::NotADirectory(_) => FsError::NotADirectory(path.to_string()),
        Qnx6Error::NotAFile(_) => FsError::NotAFile(path.to_string()),
        Qnx6Error::Io(error) => FsError::Io(error),
        other => FsError::Filesystem(format!("QNX6 error: {other}")),
    }
}

/// Convert QNX's unsigned Unix-seconds timestamps to UTC.
fn timestamp(seconds: u32) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(i64::from(seconds), 0)
}

/// The bytes of the data blocks, and of the blocks that hold their addresses.
///
/// The inode does not count its blocks, so the result is too large for a file
/// with holes.
fn allocated_bytes(size: u64, levels: u8, block_size: u32) -> Option<u64> {
    let block_size = u64::from(block_size);
    // An address has four bytes.
    let addresses = (block_size / 4).max(2);
    let mut blocks = size.div_ceil(block_size);
    let mut total = blocks;
    for _ in 0..levels {
        blocks = blocks.div_ceil(addresses);
        total = total.checked_add(blocks)?;
    }
    total.checked_mul(block_size)
}

/// Metadata shared by direct queries and directory-listing entries.
fn metadata_of(inode: &Qnx6Inode, block_size: u32) -> FsMetadata {
    let is_dir = inode.file_type().is_directory();
    FsMetadata {
        size: if is_dir { 0 } else { inode.size() },
        allocated: allocated_bytes(inode.size(), inode.levels(), block_size),
        is_dir,
        is_symlink: inode.file_type().is_symbolic_link(),
        created: timestamp(inode.created_time()),
        modified: timestamp(inode.modified_time()),
        accessed: timestamp(inode.accessed_time()),
        readonly: inode.permissions() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

/// Cross-platform entry flags inferred from a QNX6 inode.
fn entry_flags(inode: &Qnx6Inode, recovered_deleted_name: bool) -> FsEntryFlags {
    let mut flags = FsEntryFlags::empty();
    if inode.file_type().is_symbolic_link() {
        flags |= FsEntryFlags::REPARSE_POINT;
    }
    // QNX6 status 2 marks a deleted inode. A live snapshot should not
    // normally point at one, but preserving the flag is useful on damaged
    // or forensically interesting directory trees.
    if recovered_deleted_name || inode.status() == 2 {
        flags |= FsEntryFlags::DELETED;
    }
    flags
}

/// A QNX6 Power-Safe volume exposed through [`TargetFilesystem`].
pub struct Qnx6Filesystem<R: Read + Seek> {
    volume: Qnx6<R>,
    notices: Vec<String>,
    resolved: PathCache<Qnx6Inode>,
}

impl<R: Read + Seek> std::fmt::Debug for Qnx6Filesystem<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qnx6Filesystem")
            .field("volume", &self.volume)
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

impl<R: Read + Seek> Qnx6Filesystem<R> {
    /// Open the newest valid QNX6 snapshot over `reader`.
    ///
    /// # Errors
    ///
    /// Returns an error when neither superblock copy validates, their
    /// immutable geometry conflicts, or the active inode tree/root cannot be
    /// read.
    pub fn new(reader: R) -> FsResult<Self> {
        let volume = Qnx6::new(reader).map_err(|error| map_qnx6_error(error, "<open>"))?;
        let mut notices = Vec::new();
        if !volume.primary_copy_valid() {
            notices.push(
                "QNX6 primary superblock is invalid; opened the trailing snapshot copy".to_string(),
            );
        }
        if !volume.secondary_copy_valid() {
            notices.push(
                "QNX6 trailing superblock is invalid; opened the primary snapshot copy".to_string(),
            );
        }
        debug!(
            active_copy = ?volume.active_copy(),
            serial = volume.superblock().serial(),
            block_size = volume.superblock().block_size(),
            blocks = volume.superblock().num_blocks(),
            inodes = volume.superblock().num_inodes(),
            volume_id = %identity::uuid(volume.superblock().volume_id()),
            "opened a QNX6 Power-Safe volume"
        );
        Ok(Self {
            volume,
            notices,
            resolved: PathCache::new("QNX6"),
        })
    }

    /// Access the underlying format parser.
    #[must_use]
    pub const fn volume(&self) -> &Qnx6<R> {
        &self.volume
    }

    fn resolve(&mut self, path: &str) -> FsResult<Qnx6Inode> {
        if let Some(inode) = self.resolved.get(path) {
            return Ok(inode.clone());
        }
        let normalized = normalize_path(path);
        let inode = self
            .volume
            .resolve_path(normalized.as_bytes())
            .map_err(|error| map_qnx6_error(error, path))?;
        self.resolved.insert(path, inode.clone());
        Ok(inode)
    }

    fn read_inode_directory(
        &mut self,
        path: &str,
        directory: &Qnx6Inode,
    ) -> FsResult<Vec<FsEntry>> {
        let raw_entries = self
            .volume
            .read_directory(directory)
            .map_err(|error| map_qnx6_error(error, path))?;
        let parent = Path::new("/").join(normalize_path(path).as_ref());

        let mut entries = Vec::new();
        entries
            .try_reserve(raw_entries.len())
            .map_err(|_| FsError::Filesystem("could not allocate QNX6 directory listing".into()))?;
        for raw in raw_entries {
            if matches!(raw.name(), b"." | b"..") {
                continue;
            }
            let recovered_deleted_name = raw.is_deleted();
            let inode = self
                .volume
                .directory_entry_inode(&raw)
                .map_err(|error| map_qnx6_error(error, path))?;
            let name = string_from_bytes(raw.into_name());
            entries.push(FsEntry {
                path: parent.join(&name),
                name,
                flags: entry_flags(&inode, recovered_deleted_name),
                file_id: Some(u64::from(inode.number())),
                metadata: metadata_of(&inode, self.volume.superblock().block_size()),
            });
        }
        Ok(entries)
    }
}

impl<R: Read + Seek + Send> TargetFilesystem for Qnx6Filesystem<R> {
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        let inode = self.resolve(path)?;
        if metadata.is_dir {
            Ok(OpenedTarget::directory(path, metadata, inode))
        } else {
            Ok(OpenedTarget::file(path, metadata, inode))
        }
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let inode = self.resolved.file_context(file)?;
        self.volume
            .read_file_range(inode, offset, buffer)
            .map_err(|error| map_qnx6_error(error, file.path()))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let inode = self.resolved.directory_context(directory)?.clone();
        self.read_inode_directory(directory.path(), &inode)
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        let inode = self.resolve(path)?;
        self.volume
            .read_file(&inode)
            .map_err(|error| map_qnx6_error(error, path))
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let inode = self.resolve(path)?;
        self.volume
            .read_file_range(&inode, offset, buffer)
            .map_err(|error| map_qnx6_error(error, path))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        found(self.resolve(path))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |inode| inode.file_type().is_directory())
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |inode| {
            !inode.file_type().is_directory()
        })
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        let inode = self.resolve(path)?;
        Ok(metadata_of(&inode, self.volume.superblock().block_size()))
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        let directory = self.resolve(path)?;
        self.read_inode_directory(path, &directory)
    }

    fn read_link(&mut self, path: &str) -> FsResult<Vec<u8>> {
        let inode = self.resolve(path)?;
        let is_link = inode.file_type().is_symbolic_link();
        read_link_target(path, is_link, inode.size(), |offset, buffer| {
            self.volume
                .read_file_range(&inode, offset, buffer)
                .map_err(|error| map_qnx6_error(error, path))
        })
    }

    fn total_size(&self) -> Option<u64> {
        self.volume.superblock().volume_size().ok()
    }

    fn free_space(&mut self) -> Option<u64> {
        Some(
            u64::from(self.volume.superblock().free_blocks())
                * u64::from(self.volume.superblock().block_size()),
        )
    }

    fn volume_uuid(&self) -> Option<String> {
        Some(identity::uuid(self.volume.superblock().volume_id()))
    }

    fn notices(&self) -> Vec<String> {
        self.notices.clone()
    }
}

/// Driver for QNX6 Power-Safe volumes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Qnx6Driver;

impl FilesystemDriver for Qnx6Driver {
    fn name(&self) -> &'static str {
        "qnx6"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Qnx6
    }

    fn open(
        &self,
        reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Ok(Box::new(Qnx6Filesystem::new(reader)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmnt_testkit::qnx6::{
        self, FixtureByteOrder, HELLO_DATA, INDIRECT_FILE_SIZE, INNER_DATA, LONG_DATA, LONG_NAME,
        PRIMARY_SUPERBLOCK_OFFSET,
    };

    fn fixture_filesystem() -> Box<dyn TargetFilesystem> {
        Qnx6Driver
            .open(
                Box::new(std::io::Cursor::new(qnx6::image(
                    FixtureByteOrder::Little,
                    1,
                    2,
                ))),
                DetectedBootSector::Qnx6,
            )
            .expect("open synthetic QNX6 through the driver")
    }

    #[test]
    fn the_allocated_size_has_the_blocks_of_the_addresses() {
        for (size, levels, blocks) in [
            (0, 0, 0),
            (1, 0, 1),
            (1025, 0, 2),
            // 17 data blocks need one block of 256 addresses.
            (17 * 1024, 1, 18),
            // 300 data blocks need two of them, and a block above these.
            (300 * 1024, 2, 303),
        ] {
            assert_eq!(allocated_bytes(size, levels, 1024), Some(blocks * 1024));
        }
        assert_eq!(allocated_bytes(u64::MAX, 5, 1024), None);
    }

    #[test]
    fn timestamps_cover_the_unsigned_qnx_range() {
        assert_eq!(
            timestamp(u32::MAX)
                .expect("u32 seconds fit chrono")
                .timestamp(),
            i64::from(u32::MAX)
        );
    }

    #[test]
    fn adapter_lists_and_reads_every_name_form() {
        let mut filesystem = fixture_filesystem();
        let entries = filesystem.read_dir("/").expect("root listing");
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            [
                "hello.txt",
                "subdir",
                LONG_NAME,
                "indirect.bin",
                "sparse.bin"
            ]
        );
        assert_eq!(filesystem.read("/hello.txt").expect("hello"), HELLO_DATA);
        assert_eq!(
            filesystem.read("/subdir/inner.txt").expect("nested file"),
            INNER_DATA
        );
        assert_eq!(
            filesystem.read(LONG_NAME).expect("long-named file"),
            LONG_DATA
        );
    }

    #[test]
    fn adapter_exposes_a_root_file_deleted_from_the_newest_snapshot() {
        let image = qnx6::image_with_deleted_root_file(FixtureByteOrder::Little);
        let mut filesystem =
            Qnx6Filesystem::new(std::io::Cursor::new(image)).expect("open recovery fixture");
        let entries = filesystem.read_dir("/").expect("root listing");
        let hello = entries
            .iter()
            .find(|entry| entry.name == "hello.txt")
            .expect("deleted root file should remain visible");
        assert!(hello.flags.contains(FsEntryFlags::DELETED));
        assert_eq!(
            hello.metadata.size,
            u64::try_from(HELLO_DATA.len()).expect("fixture length fits u64")
        );
        assert_eq!(
            filesystem.read("/hello.txt").expect("deleted file"),
            HELLO_DATA
        );
    }

    #[test]
    fn adapter_metadata_ranges_and_identity_are_mount_ready() {
        let mut filesystem = fixture_filesystem();
        let hello = filesystem.metadata("hello.txt").expect("hello metadata");
        assert_eq!(
            hello.size,
            u64::try_from(HELLO_DATA.len()).expect("fixture length fits u64")
        );
        assert!(!hello.is_dir);
        assert!(!hello.readonly);
        let inner = filesystem
            .metadata("subdir/inner.txt")
            .expect("inner metadata");
        assert!(inner.readonly, "mode 0400 has no write permission bits");

        let mut boundary = [0_u8; 6];
        assert_eq!(
            filesystem
                .read_at(
                    "indirect.bin",
                    u64::try_from(INDIRECT_FILE_SIZE).expect("fixture size fits u64") - 2,
                    &mut boundary,
                )
                .expect("tail range"),
            2
        );
        assert_eq!(&boundary[..2], [16, 16]);
        assert_eq!(
            filesystem.volume_uuid().as_deref(),
            Some("12345678-9abc-4def-8001-23456789abcd")
        );
        assert_eq!(
            filesystem.total_size(),
            Some(u64::try_from(qnx6::VOLUME_SIZE).expect("fixture volume fits u64"))
        );
        assert!(filesystem.free_space().is_some());
    }

    #[test]
    fn adapter_reports_superblock_fallback() {
        let mut image = qnx6::image(FixtureByteOrder::Little, 1, 2);
        image[PRIMARY_SUPERBLOCK_OFFSET + 4] ^= 1;
        let filesystem =
            Qnx6Filesystem::new(std::io::Cursor::new(image)).expect("trailing superblock survives");
        assert_eq!(filesystem.notices.len(), 1);
        assert!(filesystem.notices[0].contains("primary superblock"));
    }
}
