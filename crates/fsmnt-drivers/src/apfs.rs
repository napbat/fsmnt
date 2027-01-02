//! APFS adapter over the vendored `fs-apfs` parser.
//!
//! An APFS *container* can hold several *volumes*; [`ApfsFilesystem`]
//! selects one — by default the Data-role volume, the modern macOS
//! user-data volume — and exposes its file tree through
//! [`TargetFilesystem`]. [`ApfsDriver`] registers it for
//! [`DetectedBootSector::Apfs`].
//!
//! `decmpfs`-compressed files and `FileVault`-encrypted volumes surface as
//! typed errors rather than as empty or garbage data.

mod details;
mod write;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_apfs::{
    Apfs, ApfsError, ApfsSuperblock, ApfsTimestamp, DataStream, DirEntry, DirEntryType,
    ExtendedFields, File, FileType, Inode, Volume, VolumeRole, Xattr,
};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemOpenOptions, FilesystemRoot, OpenError, reject_unsupported_recovery,
};
use fsmnt_parser_core::io::{ReadAt, ReadCursor, WriteAt};
use fsmnt_parser_core::memory::{OutOfMemory, try_box};
use fsmnt_vfs::{
    AttributeEntry, DetailMask, FsDetails, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult,
    ListDetail, ListOutcome, ListPosition, TargetFilesystem, VolumeInfo,
};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, ListVisitor, NodeKind, link_flags,
};
use crate::identity;

pub use write::WritableApfsFilesystem;

/// The name of the driver.
const NAME: &str = "apfs";

/// Why a container does not give the volume that the caller asked for.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ApfsVolumeError {
    /// The container is empty.
    #[error("APFS container has no volumes")]
    Empty,
    /// No volume has this index.
    #[error("APFS volume index {index} out of range (container has {volumes})")]
    Index {
        /// The index that the caller asked for.
        index: usize,
        /// The number of volumes.
        volumes: usize,
    },
    /// No volume has this role.
    #[error("no APFS volume with role {0:?}")]
    Role(VolumeRole),
    /// APFS has no role with this name.
    #[error("unknown APFS volume role {0:?}")]
    UnknownRole(String),
    /// No volume has this name.
    #[error("no APFS volume named {0:?}")]
    Name(String),
    /// The volume with this name is encrypted. The error is the value of an
    /// [`FsError::KeyRequired`].
    #[error(
        "APFS volume '{0}' is FileVault-encrypted; a key is required and key-based unlock is not \
         supported"
    )]
    Encrypted(String),
}

impl From<ApfsVolumeError> for FsError {
    fn from(error: ApfsVolumeError) -> Self {
        Self::format(error)
    }
}

impl FormatError for ApfsError {
    fn at(self, path: &str) -> FsError {
        match self {
            Self::NotFound { .. } => FsError::with_path(FsError::NotFound, path),
            Self::NotADirectory => FsError::with_path(FsError::NotADirectory, path),
            Self::NotAFile => FsError::with_path(FsError::NotAFile, path),
            Self::AlreadyExists => FsError::with_path(FsError::AlreadyExists, path),
            Self::NotEmpty => FsError::with_path(FsError::DirectoryNotEmpty, path),
            Self::InvalidName | Self::MoveIntoItself => {
                FsError::with_path(FsError::InvalidPath, path)
            }
            Self::SystemObject => FsError::with_path(FsError::PermissionDenied, path),
            Self::NoSpace => FsError::NoSpace,
            Self::FileTooLarge => FsError::FileTooLarge,
            Self::InvalidLinkTarget => FsError::InvalidArgument,
            Self::UnknownHandle => FsError::ForeignHandle,
            Self::Io(error) => FsError::Io(error),
            Self::OutOfMemory => FsError::OutOfMemory,
            error => FsError::format(error),
        }
    }
}

/// The extended attribute that marks a `decmpfs`-compressed file.
const DECMPFS_XATTR: &str = "com.apple.decmpfs";

/// Selects which volume of an APFS container the adapter opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeSelector {
    /// Pick automatically — prefer the Data role, then System, else the
    /// first volume.
    Auto,
    /// The volume at this index in the container's volume list.
    Index(usize),
    /// The first volume with this role.
    Role(VolumeRole),
    /// The first volume with this exact name.
    Name(String),
}

fn parse_volume_role(role: &str) -> Option<VolumeRole> {
    match role.to_ascii_lowercase().as_str() {
        "none" => Some(VolumeRole::None),
        "system" => Some(VolumeRole::System),
        "user" => Some(VolumeRole::User),
        "recovery" => Some(VolumeRole::Recovery),
        "vm" => Some(VolumeRole::Vm),
        "preboot" => Some(VolumeRole::Preboot),
        "installer" => Some(VolumeRole::Installer),
        "data" => Some(VolumeRole::Data),
        "baseband" => Some(VolumeRole::Baseband),
        "update" => Some(VolumeRole::Update),
        "xart" => Some(VolumeRole::Xart),
        "hardware" => Some(VolumeRole::Hardware),
        "backup" => Some(VolumeRole::Backup),
        "enterprise" => Some(VolumeRole::Enterprise),
        "prelogin" => Some(VolumeRole::Prelogin),
        _ => None,
    }
}

fn requested_volume(root: &FilesystemRoot) -> FsResult<VolumeSelector> {
    match root {
        FilesystemRoot::Default => Ok(VolumeSelector::Auto),
        FilesystemRoot::Index(index) => Ok(VolumeSelector::Index(*index)),
        FilesystemRoot::Name(name) => Ok(VolumeSelector::Name(name.clone())),
        FilesystemRoot::Role(role) => parse_volume_role(role)
            .map(VolumeSelector::Role)
            .ok_or_else(|| ApfsVolumeError::UnknownRole(role.clone()).into()),
        FilesystemRoot::TopLevel | FilesystemRoot::Path(_) | FilesystemRoot::Id(_) => {
            Err(OpenError::UnsupportedRoot {
                driver: NAME,
                root: root.clone(),
            }
            .into())
        }
    }
}

/// Convert an APFS timestamp to UTC, mapping the zero ("unset") value and
/// out-of-range values to `None`.
fn ts_to_utc(ts: ApfsTimestamp) -> Option<DateTime<Utc>> {
    if ts.is_zero() { None } else { ts.to_chrono() }
}

/// Choose the volume index for `selector` from a container's volumes.
///
/// `Auto` prefers the Data-role volume (the modern split-volume layout),
/// then a System-role volume, and otherwise the first volume.
///
/// # Errors
///
/// Returns an error if the container has no volumes or the selector
/// matches none of them.
fn select_volume_index(
    volumes: &[ApfsSuperblock],
    selector: &VolumeSelector,
) -> Result<usize, ApfsVolumeError> {
    if volumes.is_empty() {
        return Err(ApfsVolumeError::Empty);
    }
    match selector {
        VolumeSelector::Auto => Ok(volumes
            .iter()
            .position(|v| v.role == VolumeRole::Data)
            .or_else(|| volumes.iter().position(|v| v.role == VolumeRole::System))
            .unwrap_or(0)),
        VolumeSelector::Index(index) => {
            if *index < volumes.len() {
                Ok(*index)
            } else {
                Err(ApfsVolumeError::Index {
                    index: *index,
                    volumes: volumes.len(),
                })
            }
        }
        VolumeSelector::Role(role) => volumes
            .iter()
            .position(|v| v.role == *role)
            .ok_or(ApfsVolumeError::Role(*role)),
        VolumeSelector::Name(name) => volumes
            .iter()
            .position(|v| &v.name == name)
            .ok_or_else(|| ApfsVolumeError::Name(name.clone())),
    }
}

/// Finds the volume for `selector`, which must not be encrypted.
fn readable_volume<R: ReadAt>(
    apfs: &Apfs,
    cursor: &mut ReadCursor<'_, R>,
    selector: &VolumeSelector,
) -> FsResult<(usize, ApfsSuperblock)> {
    let mut volumes = apfs.volumes(cursor).at("/")?;
    let index = select_volume_index(&volumes, selector)?;
    let superblock = volumes.swap_remove(index);
    if superblock.is_encrypted() {
        return Err(FsError::key_required(ApfsVolumeError::Encrypted(
            superblock.name,
        )));
    }
    Ok((index, superblock))
}

/// The BSD flag of a file whose content is compressed in an attribute
/// (`UF_COMPRESSED`).
const BSD_COMPRESSED: u32 = 0x20;

/// What the extended fields of an inode tell about its data stream.
struct StreamSizes {
    /// The logical size, or zero when the inode carries no data stream.
    size: u64,
    /// The bytes on the disk. The inode of a compressed file does not know them.
    allocated: Option<u64>,
}

fn stream_sizes(inode: &Inode) -> Result<StreamSizes, ApfsError> {
    // The content of a directory is in the catalog of the volume.
    if inode.is_directory() {
        return Ok(StreamSizes {
            size: 0,
            allocated: Some(0),
        });
    }
    let fields = ExtendedFields::parse(&inode.xfields)?;
    let is_compressed = inode.bsd_flags & BSD_COMPRESSED != 0;
    let Some(bytes) = fields.dstream() else {
        return Ok(StreamSizes {
            size: 0,
            allocated: (!is_compressed).then_some(0),
        });
    };
    let stream = DataStream::parse(bytes)?;
    // APFS counts the holes as allocated.
    let holes = fields.sparse_byte_count().unwrap_or(0);
    Ok(StreamSizes {
        size: stream.size,
        allocated: (!is_compressed).then(|| stream.alloced_size.saturating_sub(holes)),
    })
}

/// Build [`FsMetadata`] from an APFS inode.
fn metadata_of(inode: &Inode, sizes: &StreamSizes) -> FsMetadata {
    FsMetadata {
        size: sizes.size,
        allocated: sizes.allocated,
        is_dir: inode.is_directory(),
        is_symlink: inode.file_type() == FileType::Symlink,
        created: ts_to_utc(inode.created()),
        modified: ts_to_utc(inode.modified()),
        accessed: ts_to_utc(inode.accessed()),
        readonly: inode.permissions() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

/// The object that a path names.
#[derive(Debug)]
pub struct ApfsNode {
    obj_id: u64,
    inode: Inode,
}

/// The APFS part of an [`ApfsFilesystem`].
pub struct ApfsFormat<R> {
    reader: R,
    volume: Volume,
    label: String,
    volume_uuid: [u8; 16],
    block_size: u32,
    total_size: u64,
}

impl<R> fmt::Debug for ApfsFormat<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApfsFormat")
            .field("volume_uuid", &self.volume_uuid)
            .field("block_size", &self.block_size)
            .field("total_size", &self.total_size)
            .finish_non_exhaustive()
    }
}

/// One volume of a raw APFS container exposed as a [`TargetFilesystem`].
pub type ApfsFilesystem<R> = FormatFilesystem<ApfsFormat<R>>;

impl<R: ReadAt> FormatFilesystem<ApfsFormat<R>> {
    /// Open an APFS container and its automatically selected volume.
    ///
    /// # Errors
    ///
    /// Returns an error when the container cannot be mounted, has no
    /// volumes, or the selected volume is `FileVault`-encrypted.
    pub fn new(reader: R) -> FsResult<Self> {
        Self::open(reader, &VolumeSelector::Auto)
    }

    /// Open an APFS container, choosing a volume with `selector`.
    ///
    /// # Errors
    ///
    /// Returns an error when the container cannot be mounted, the selector
    /// matches no volume, or the selected volume is `FileVault`-encrypted.
    pub fn open(reader: R, selector: &VolumeSelector) -> FsResult<Self> {
        let mut cursor = ReadCursor::new(&reader);
        let apfs = Apfs::new(&mut cursor).at("/")?;
        let (index, mut superblock) = readable_volume(&apfs, &mut cursor, selector)?;
        let block_size = apfs.block_size();
        let total_size = apfs.block_count().saturating_mul(u64::from(block_size));
        let volume_uuid = superblock.vol_uuid.0;
        debug!(
            volume = %superblock.name,
            role = ?superblock.role,
            index,
            block_size,
            size_bytes = total_size,
            "opened an APFS volume from its container"
        );
        let volume = Volume::open(&apfs, &mut cursor, index).at("/")?;
        Self::from_format(ApfsFormat {
            reader,
            volume,
            label: core::mem::take(&mut superblock.name),
            volume_uuid,
            block_size,
            total_size,
        })
    }
}

impl<R: ReadAt> ApfsFormat<R> {
    /// The position of one request in the source.
    fn cursor(&self) -> ReadCursor<'_, R> {
        ReadCursor::new(&self.reader)
    }

    /// Reads the metadata of the file `id`, whose directory entry states `file_type`.
    fn describe(&self, id: u64, file_type: DirEntryType) -> FsResult<(FsMetadata, FsEntryFlags)> {
        let metadata = match self.volume.inode(&mut self.cursor(), id) {
            Ok(Some(inode)) => metadata_of(
                &inode,
                &stream_sizes(&inode).unwrap_or(StreamSizes {
                    size: 0,
                    allocated: None,
                }),
            ),
            // This is no damage of the inode.
            Err(ApfsError::OutOfMemory) => return Err(FsError::OutOfMemory),
            Ok(None) | Err(_) => FsMetadata {
                is_dir: file_type == DirEntryType::Directory,
                ..FsMetadata::default()
            },
        };
        Ok((metadata, link_flags(file_type == DirEntryType::Symlink)))
    }

    /// Convert an APFS [`DirEntry`] to an [`FsEntry`].
    ///
    /// The child inode is looked up best-effort: on failure the entry still
    /// appears, classified by the directory record's own type byte, so one
    /// unreadable inode never aborts a listing.
    fn entry_to_fs_entry(&self, entry: DirEntry) -> FsResult<FsEntry> {
        let (metadata, flags) = self.describe(entry.file_id, entry.file_type)?;
        Ok(FsEntry {
            name: entry.name,
            flags,
            file_id: Some(entry.file_id),
            metadata,
        })
    }
}

impl<R: ReadAt> Format for ApfsFormat<R> {
    type Node = ApfsNode;
    type Stream = File;
    type Error = ApfsError;

    fn resolve(&self, path: &str) -> FsResult<ApfsNode> {
        let mut reader = self.cursor();
        let obj_id = self.volume.resolve_path(&mut reader, path).at(path)?;
        let inode = self
            .volume
            .inode(&mut reader, obj_id)
            .at(path)?
            .ok_or_else(|| FsError::with_path(FsError::NotFound, path))?;
        Ok(ApfsNode { obj_id, inode })
    }

    fn kind(&self, node: &ApfsNode, _path: &str) -> FsResult<NodeKind> {
        Ok(if node.inode.is_directory() {
            NodeKind::Directory
        } else if node.inode.file_type() == FileType::Regular {
            NodeKind::File
        } else {
            NodeKind::Other
        })
    }

    fn metadata(&self, node: &ApfsNode, path: &str) -> FsResult<FsMetadata> {
        let sizes = stream_sizes(&node.inode).at(path)?;
        Ok(metadata_of(&node.inode, &sizes))
    }

    fn list(&self, node: &ApfsNode, path: &str) -> FsResult<Vec<FsEntry>> {
        if !node.inode.is_directory() {
            return Err(FsError::with_path(FsError::NotADirectory, path));
        }
        let raw = self.volume.read_dir(&mut self.cursor(), node.obj_id);
        let raw = raw.at(path)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(raw.len())
            .map_err(OutOfMemory::from)?;
        for entry in raw {
            entries.push(self.entry_to_fs_entry(entry)?);
        }
        Ok(entries)
    }

    fn list_from(
        &self,
        node: &ApfsNode,
        path: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> Option<FsResult<ListOutcome>> {
        Some(self.list_names(node, path, from, detail, visit))
    }

    fn details(&self, node: &ApfsNode, path: &str, want: DetailMask) -> FsResult<FsDetails> {
        details::of(node, want).at(path)
    }

    fn list_attributes(
        &self,
        node: &ApfsNode,
        path: &str,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        self.list_xattrs(node, path, visit)
    }

    fn read_attribute(
        &self,
        node: &ApfsNode,
        path: &str,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        self.read_xattr(node, path, name, offset, buffer)
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume(&self.label, self.volume.name_comparison())?)
    }

    fn open_stream(&self, node: &ApfsNode, path: &str) -> FsResult<File> {
        if node.inode.file_type() != FileType::Regular {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        let mut reader = self.cursor();
        let size = stream_sizes(&node.inode).at(path)?.size;
        let catalog = self.volume.catalog();
        if Xattr::contains_name(catalog, &mut reader, node.obj_id, DECMPFS_XATTR).at(path)? {
            return Err(FsError::Unsupported(
                "read a file that APFS compressed (decmpfs)",
            ));
        }
        File::open(catalog, &mut reader, node.inode.private_id, size).at(path)
    }

    fn length(_node: &ApfsNode, stream: &File) -> u64 {
        stream.size()
    }

    fn read_at(
        &self,
        _node: &ApfsNode,
        stream: &File,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, ApfsError> {
        stream.read_at(&mut self.cursor(), self.block_size, offset, buffer)
    }

    fn read_link(&self, node: &ApfsNode, path: &str) -> FsResult<Vec<u8>> {
        if node.inode.file_type() != FileType::Symlink {
            return Err(FsError::with_path(FsError::InvalidPath, path));
        }
        self.volume
            .read_symlink(&mut self.cursor(), node.obj_id)
            .map(String::into_bytes)
            .at(path)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.total_size)
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(&self.volume_uuid).ok()
    }
}

/// [`FilesystemDriver`] for APFS containers.
///
/// Opens the container's Data-role volume, falling back to System and then
/// to the first volume. Use [`ApfsFilesystem::open`] directly to choose a
/// different volume.
#[derive(Debug)]
pub struct ApfsDriver;

impl FilesystemDriver for ApfsDriver {
    fn name(&self) -> &'static str {
        NAME
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Apfs
    }

    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        ApfsFilesystem::new(reader)?.boxed()
    }

    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        ApfsFilesystem::open(reader, &requested_volume(options.root())?)?.boxed()
    }

    /// Fails without [the option](FilesystemOpenOptions::with_unproven_writes) for changes
    /// that no macOS has checked.
    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        Ok(try_box(WritableApfsFilesystem::with_options(
            device, options,
        )?)?)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    /// `ApfsSuperblock` has no public constructor, so the selector tests
    /// parse a synthetic block carrying just the fields they read.
    fn superblock(name: &str, role: VolumeRole) -> ApfsSuperblock {
        let mut block = vec![0u8; fs_apfs::volume::APFS_SUPERBLOCK_SIZE];
        block[0x18..0x1C].copy_from_slice(&0x0000_000Du32.to_le_bytes()); // FS object type
        block[0x20..0x24].copy_from_slice(&u32::from_le_bytes(*b"APSB").to_le_bytes());
        let name_bytes = name.as_bytes();
        block[0x2C0..0x2C0 + name_bytes.len()].copy_from_slice(name_bytes);
        block[0x3C4..0x3C6].copy_from_slice(&role_field(role).to_le_bytes());
        ApfsSuperblock::parse(&block).expect("synthetic volume superblock")
    }

    /// The `apfs_role` field value for the roles the tests use.
    fn role_field(role: VolumeRole) -> u16 {
        match role {
            VolumeRole::None => 0x0000,
            VolumeRole::System => 0x0001,
            VolumeRole::Data => 0x0040,
            other => panic!("unsupported test role {other:?}"),
        }
    }

    /// A regular file with a data stream of 5000 bytes in 12288 allocated ones,
    /// and with holes of 4096 bytes.
    fn sparse_file(bsd_flags: u32) -> Inode {
        let mut record = vec![0_u8; fs_apfs::inode::J_INODE_VAL_SIZE];
        record[68..72].copy_from_slice(&bsd_flags.to_le_bytes());
        record[80..82].copy_from_slice(&0o100_644_u16.to_le_bytes());
        // Two fields with 40 and 8 bytes.
        for field in [2_u16, 56] {
            record.extend_from_slice(&field.to_le_bytes());
        }
        record.extend_from_slice(&[8, 0, 40, 0, 13, 0, 8, 0]);
        for value in [5000_u64, 12288, 0, 0, 0, 4096] {
            record.extend_from_slice(&value.to_le_bytes());
        }
        Inode::parse(&record).expect("an inode")
    }

    #[test]
    fn the_allocated_size_leaves_out_holes() {
        let inode = sparse_file(0);
        let metadata = metadata_of(&inode, &stream_sizes(&inode).expect("sizes"));
        assert_eq!((metadata.size, metadata.allocated), (5000, Some(8192)));
        // The attribute with the content of a compressed file also counts.
        let inode = sparse_file(BSD_COMPRESSED);
        assert_eq!(stream_sizes(&inode).expect("sizes").allocated, None);
    }

    #[test]
    fn generic_root_selection_maps_to_apfs_volumes() {
        assert_eq!(
            requested_volume(&FilesystemRoot::Index(2)).expect("index"),
            VolumeSelector::Index(2)
        );
        assert_eq!(
            requested_volume(&FilesystemRoot::Name("Data".to_string())).expect("name"),
            VolumeSelector::Name("Data".to_string())
        );
        assert_eq!(
            requested_volume(&FilesystemRoot::Role("DATA".to_string())).expect("role"),
            VolumeSelector::Role(VolumeRole::Data)
        );
        assert!(requested_volume(&FilesystemRoot::Path("root".to_string())).is_err());
        assert!(requested_volume(&FilesystemRoot::Role("unknown".to_string())).is_err());
    }

    #[test]
    fn auto_selector_prefers_the_data_volume() {
        let volumes = [
            superblock("System", VolumeRole::System),
            superblock("Data", VolumeRole::Data),
            superblock("Other", VolumeRole::None),
        ];
        assert_eq!(
            select_volume_index(&volumes, &VolumeSelector::Auto).expect("selection"),
            1
        );
    }

    #[test]
    fn auto_selector_falls_back_to_system_then_first() {
        let with_system = [
            superblock("Other", VolumeRole::None),
            superblock("System", VolumeRole::System),
        ];
        assert_eq!(
            select_volume_index(&with_system, &VolumeSelector::Auto).expect("selection"),
            1
        );

        let no_roles = [
            superblock("First", VolumeRole::None),
            superblock("Second", VolumeRole::None),
        ];
        assert_eq!(
            select_volume_index(&no_roles, &VolumeSelector::Auto).expect("selection"),
            0
        );
    }

    #[test]
    fn index_selector_validates_range() {
        let volumes = [superblock("Only", VolumeRole::Data)];
        assert_eq!(
            select_volume_index(&volumes, &VolumeSelector::Index(0)).expect("selection"),
            0
        );
        assert_eq!(
            select_volume_index(&volumes, &VolumeSelector::Index(5)),
            Err(ApfsVolumeError::Index {
                index: 5,
                volumes: 1
            })
        );
    }

    #[test]
    fn role_and_name_selectors_match_or_error() {
        let volumes = [
            superblock("Macintosh HD", VolumeRole::System),
            superblock("Macintosh HD - Data", VolumeRole::Data),
        ];
        assert_eq!(
            select_volume_index(&volumes, &VolumeSelector::Role(VolumeRole::Data))
                .expect("selection"),
            1
        );
        assert!(
            select_volume_index(&volumes, &VolumeSelector::Role(VolumeRole::Recovery)).is_err()
        );
        assert_eq!(
            select_volume_index(&volumes, &VolumeSelector::Name("Macintosh HD".to_string()))
                .expect("selection"),
            0
        );
        assert!(select_volume_index(&volumes, &VolumeSelector::Name("Nope".to_string())).is_err());
    }

    #[test]
    fn empty_container_is_rejected() {
        assert_eq!(
            select_volume_index(&[], &VolumeSelector::Auto),
            Err(ApfsVolumeError::Empty)
        );
    }

    #[test]
    fn error_mapping_preserves_not_found() {
        let missing = ApfsError::NotFound {
            what: "path component",
        };
        assert!(matches!(missing.at("/missing"), FsError::NotFound(p) if p == "/missing"));
        let FsError::Format(error) = ApfsError::Unsupported("snapshots").at("/x") else {
            panic!("the error of the parser must stay");
        };
        assert!(matches!(
            error.downcast_ref(),
            Some(ApfsError::Unsupported("snapshots"))
        ));
    }

    #[test]
    fn zero_timestamp_is_treated_as_unset() {
        assert!(ts_to_utc(ApfsTimestamp::from(0)).is_none());
        assert!(ts_to_utc(ApfsTimestamp::from(1_700_000_000_000_000_000)).is_some());
    }
}
