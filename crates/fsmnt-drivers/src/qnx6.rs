//! QNX6 Power-Safe adapter over the `fs-qnx6` parser.

mod details;
mod write;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_qnx6::{Qnx6, Qnx6Error, Qnx6Inode};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemOpenOptions, reject_unsupported_recovery, reject_unsupported_root,
};
use fsmnt_parser_core::io::{ReadAt, WriteAt};
use fsmnt_parser_core::memory::try_box;
use fsmnt_vfs::{
    DetailMask, FsDetails, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, TargetFilesystem,
    VolumeInfo, relative_path,
};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, NodeKind, link_flags, read_link_target,
    string_from_bytes,
};
use crate::identity;

pub use write::WritableQnx6Filesystem;

impl FormatError for Qnx6Error {
    fn at(self, path: &str) -> FsError {
        let kind: fn(String) -> FsError = match self {
            Self::NotFound => FsError::NotFound,
            Self::NotADirectory(_) => FsError::NotADirectory,
            Self::NotAFile(_) => FsError::NotAFile,
            Self::AlreadyExists => FsError::AlreadyExists,
            Self::DirectoryNotEmpty => FsError::DirectoryNotEmpty,
            Self::InvalidName | Self::MoveIntoItself => FsError::InvalidPath,
            Self::SystemInode(_) => FsError::PermissionDenied,
            Self::Io(error) => return FsError::Io(error),
            Self::ObjectTooLarge(_) | Self::AllocationFailed => return FsError::OutOfMemory,
            Self::DiskFull | Self::NoFreeInode => return FsError::NoSpace,
            Self::FileTooLarge => return FsError::FileTooLarge,
            Self::InvalidLinkTarget => return FsError::InvalidArgument,
            Self::UnknownHandle => return FsError::ForeignHandle,
            error => return FsError::format(error),
        };
        FsError::with_path(kind, path)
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
    let mut flags = link_flags(inode.file_type().is_symbolic_link());
    // QNX6 status 2 marks a deleted inode. A live snapshot should not
    // normally point at one, but preserving the flag is useful on damaged
    // or forensically interesting directory trees.
    if recovered_deleted_name || inode.status() == 2 {
        flags |= FsEntryFlags::DELETED;
    }
    flags
}

/// The QNX6 part of a [`Qnx6Filesystem`].
pub struct Qnx6Format<R: ReadAt> {
    volume: Qnx6<R>,
}

impl<R: ReadAt> fmt::Debug for Qnx6Format<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Qnx6Format")
            .field("volume", &self.volume)
            .finish()
    }
}

/// A QNX6 Power-Safe volume exposed through [`TargetFilesystem`].
pub type Qnx6Filesystem<R> = FormatFilesystem<Qnx6Format<R>>;

impl<R: ReadAt> FormatFilesystem<Qnx6Format<R>> {
    /// Open the newest valid QNX6 snapshot over `reader`.
    ///
    /// # Errors
    ///
    /// Returns an error when neither superblock copy validates, their
    /// immutable geometry conflicts, or the active inode tree/root cannot be
    /// read.
    pub fn new(reader: R) -> FsResult<Self> {
        let volume = Qnx6::new(reader).at("/")?;
        debug!(
            active_copy = ?volume.active_copy(),
            serial = volume.superblock().serial(),
            block_size = volume.superblock().block_size(),
            blocks = volume.superblock().num_blocks(),
            inodes = volume.superblock().num_inodes(),
            volume_id = ?volume.superblock().volume_id(),
            "opened a QNX6 Power-Safe volume"
        );
        let primary_valid = volume.primary_copy_valid();
        let secondary_valid = volume.secondary_copy_valid();
        let mut filesystem = Self::from_format(Qnx6Format { volume })?;
        if !primary_valid {
            filesystem.add_notice(
                "QNX6 primary superblock is invalid; opened the trailing snapshot copy",
            )?;
        }
        if !secondary_valid {
            filesystem.add_notice(
                "QNX6 trailing superblock is invalid; opened the primary snapshot copy",
            )?;
        }
        Ok(filesystem)
    }

    /// Access the underlying format parser.
    #[must_use]
    pub const fn volume(&self) -> &Qnx6<R> {
        &self.format.volume
    }
}

/// The inode has the place of the content, so an open file has no more state.
impl<R: ReadAt> Format for Qnx6Format<R> {
    type Node = Qnx6Inode;
    type Stream = ();
    type Error = Qnx6Error;

    fn resolve(&self, path: &str) -> FsResult<Qnx6Inode> {
        let relative = relative_path(path).as_bytes();
        self.volume.resolve_path(relative).at(path)
    }

    fn kind(&self, node: &Qnx6Inode, _path: &str) -> FsResult<NodeKind> {
        Ok(NodeKind::directory_or_file(node.file_type().is_directory()))
    }

    fn metadata(&self, node: &Qnx6Inode, _path: &str) -> FsResult<FsMetadata> {
        Ok(metadata_of(node, self.volume.superblock().block_size()))
    }

    fn list(&self, node: &Qnx6Inode, path: &str) -> FsResult<Vec<FsEntry>> {
        let raw_entries = self.volume.read_directory(node).at(path)?;
        let mut entries = Vec::new();
        entries
            .try_reserve(raw_entries.len())
            .map_err(|_| FsError::OutOfMemory)?;
        for raw in raw_entries {
            if matches!(raw.name(), b"." | b"..") {
                continue;
            }
            let recovered_deleted_name = raw.is_deleted();
            let inode = self.volume.directory_entry_inode(&raw).at(path)?;
            entries.push(FsEntry {
                name: string_from_bytes(raw.into_name())?,
                flags: entry_flags(&inode, recovered_deleted_name),
                file_id: Some(u64::from(inode.number())),
                metadata: metadata_of(&inode, self.volume.superblock().block_size()),
            });
        }
        Ok(entries)
    }

    fn open_stream(&self, node: &Qnx6Inode, path: &str) -> FsResult<()> {
        if node.file_type().is_directory() {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        Ok(())
    }

    fn length(node: &Qnx6Inode, _stream: &()) -> u64 {
        node.size()
    }

    fn read_at(
        &self,
        node: &Qnx6Inode,
        _stream: &(),
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, Qnx6Error> {
        self.volume.read_file_range(node, offset, buffer)
    }

    fn read_link(&self, node: &Qnx6Inode, path: &str) -> FsResult<Vec<u8>> {
        let is_link = node.file_type().is_symbolic_link();
        read_link_target(path, is_link, node.size(), |offset, buffer| {
            self.volume.read_file_range(node, offset, buffer)
        })
    }

    fn details(&self, node: &Qnx6Inode, _path: &str, _want: DetailMask) -> FsResult<FsDetails> {
        Ok(details::of(node))
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume())
    }

    fn total_size(&self) -> Option<u64> {
        self.volume.superblock().volume_size().ok()
    }

    fn free_space(&self) -> Option<u64> {
        Some(
            u64::from(self.volume.superblock().free_blocks())
                * u64::from(self.volume.superblock().block_size()),
        )
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(self.volume.superblock().volume_id()).ok()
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
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Qnx6Filesystem::new(reader)?.boxed()
    }

    /// Without the option for a repair, a volume with a damaged superblock only opens for
    /// reads.
    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_root(self.name(), options)?;
        reject_unsupported_recovery(self.name(), options)?;
        Ok(try_box(WritableQnx6Filesystem::with_options(
            device, options,
        )?)?)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use fsmnt_parser_core::io::Cursor;
    use fsmnt_testkit::qnx6::{
        self, FixtureByteOrder, HELLO_DATA, INDIRECT_FILE_SIZE, INNER_DATA, LONG_DATA, LONG_NAME,
        PRIMARY_SUPERBLOCK_OFFSET,
    };

    fn fixture_filesystem() -> Box<dyn TargetFilesystem> {
        Qnx6Driver
            .open(
                Box::new(Cursor::new(qnx6::image(FixtureByteOrder::Little, 1, 2))),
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
        let filesystem = fixture_filesystem();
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
        let filesystem = Qnx6Filesystem::new(Cursor::new(image)).expect("open recovery fixture");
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
        let filesystem = fixture_filesystem();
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
            Qnx6Filesystem::new(Cursor::new(image)).expect("trailing superblock survives");
        assert_eq!(filesystem.notices.len(), 1);
        assert!(filesystem.notices[0].contains("primary superblock"));
    }
}
