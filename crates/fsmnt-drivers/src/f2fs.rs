//! Read-only F2FS adapter over the parser `fs-f2fs`.
//!
//! After an unclean stop, a volume shows the files that `fsync` wrote after the last
//! checkpoint, as Linux does. The parser applies them in memory. Without the journal
//! replay of the open options, the volume shows the checkpoint itself.

mod census;
mod details;
mod error;
mod members;
mod tree;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_f2fs::{
    F2FS_ROOT_INODE, F2fs, F2fsError, F2fsFile, F2fsFileType, F2fsInode, F2fsTimestamp, F2fsView,
};
use fsmnt_device::{DetectedBootSector, DeviceMember, DeviceSet};
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemMemberDiscovery, FilesystemMemberId, FilesystemOpenOptions,
    FscryptKeyRef, FscryptKeySpec, MissingFscryptKey, reject_unsupported_recovery,
    reject_unsupported_root,
};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push};
use fsmnt_vfs::{
    AttributeEntry, DetailMask, FsDetails, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult,
    FsTree, ListDetail, ListOutcome, ListPosition, Progress, TargetFilesystem, VolumeInfo,
};
use linux_fscrypt::{FscryptKeyDescriptor, FscryptMasterKey};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, ListVisitor, NodeKind, link_flags,
    posix_components, string_from_bytes,
};
use crate::fscrypt::key_reference;
use crate::identity;
pub use error::F2fsOpenError;

/// The name of the driver.
const NAME: &str = "f2fs";

impl FormatError for F2fsError {
    fn at(self, path: &str) -> FsError {
        match self {
            Self::Io(error) => FsError::Io(error),
            Self::NotFound => FsError::with_path(FsError::NotFound, path),
            Self::NotADirectory(_) => FsError::with_path(FsError::NotADirectory, path),
            Self::NotAFile(_) => FsError::with_path(FsError::NotAFile, path),
            Self::Cancelled => FsError::Cancelled,
            Self::OutOfMemory => FsError::OutOfMemory,
            Self::MissingFscryptKey {
                inode, ref key_ref, ..
            } => match FscryptKeyRef::from_hex(key_ref) {
                Some(key) => FsError::key_required(MissingFscryptKey { inode, key }),
                None => FsError::key_required(self),
            },
            error => FsError::format(error),
        }
    }
}

fn to_utc(time: F2fsTimestamp) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(time.seconds, time.nanoseconds)
}

fn metadata_of(inode: &F2fsInode) -> FsMetadata {
    let is_dir = inode.file_type() == F2fsFileType::Directory;
    FsMetadata {
        size: if is_dir { 0 } else { inode.size() },
        allocated: Some(inode.allocated_size()),
        is_dir,
        is_symlink: inode.file_type() == F2fsFileType::SymbolicLink,
        created: inode.created().and_then(to_utc),
        modified: to_utc(inode.modified()),
        accessed: to_utc(inode.accessed()),
        readonly: inode.mode() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

/// The metadata of a file whose inode is damaged.
fn metadata_of_type(file_type: F2fsFileType) -> FsMetadata {
    FsMetadata {
        is_dir: file_type == F2fsFileType::Directory,
        is_symlink: file_type == F2fsFileType::SymbolicLink,
        ..FsMetadata::default()
    }
}

/// An F2FS volume exposed through [`TargetFilesystem`].
pub type F2fsFilesystem<R> = FormatFilesystem<F2fsFormat<R>>;

/// The F2FS part of an [`F2fsFilesystem`].
pub struct F2fsFormat<R> {
    volume: F2fs<R>,
}

impl<R> fmt::Debug for F2fsFormat<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("F2fsFormat")
            .field("volume", &self.volume)
            .finish()
    }
}

impl<R: ReadAt> FormatFilesystem<F2fsFormat<R>> {
    /// Opens a volume on one device, with the files that `fsync` wrote after the last
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if no superblock or no checkpoint is valid, if the root
    /// directory is damaged, if the source fails, or if an allocation fails.
    pub fn new(reader: R) -> FsResult<Self> {
        let mut readers = Vec::new();
        try_push(&mut readers, Some(reader))?;
        Self::from_devices(readers, F2fsView::Recovered, &[])
    }

    /// Opens a volume, and registers `keys` for its encrypted files.
    ///
    /// The devices come in the order of the superblock, and `None` is a missing one.
    /// Only the files on it cannot be read. Without the key of an encrypted
    /// directory, its names have the form that Linux shows then.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new), and also if a key has a length that fscrypt does not
    /// accept.
    pub fn from_devices(
        readers: Vec<Option<R>>,
        view: F2fsView,
        keys: &[FscryptKeySpec],
    ) -> FsResult<Self> {
        let mut volume = F2fs::from_devices(readers, view).at("/")?;
        register_keys(&mut volume, keys)?;
        debug!(
            ?view,
            superblock = volume.superblock_copy(),
            checkpoint = volume.checkpoint().version(),
            recovered = volume.recovery().inodes,
            block_size = volume.superblock().block_size(),
            "opened an F2FS volume"
        );
        let mut filesystem = Self::from_format(F2fsFormat { volume })?;
        filesystem.report_state(view)?;
        filesystem.report_fscrypt()?;
        Ok(filesystem)
    }

    /// Returns the parser of the volume.
    #[must_use]
    pub fn volume(&self) -> &F2fs<R> {
        &self.format.volume
    }

    /// Adds a notice for each difference from a clean volume.
    #[inline(never)]
    fn report_state(&mut self, view: F2fsView) -> FsResult<()> {
        let recovery = self.format.volume.recovery();
        let is_clean = self.format.volume.checkpoint().is_clean();
        if self.format.volume.superblock_copy() != 0 {
            self.add_notice(
                "the first F2FS superblock is damaged; the volume was opened through the second one",
            )?;
        }
        if view == F2fsView::Checkpoint && !is_clean {
            self.add_notice(
                "the volume was not cleanly unmounted and replay was declined: this is the state \
                 of the last checkpoint, without the files that fsync wrote after it",
            )?;
        }
        if recovery.inodes != 0 {
            self.add_notice(&try_format(format_args!(
                "the volume was not cleanly unmounted; {} file(s) that fsync wrote after the last \
                 checkpoint were recovered in memory (nothing is written to the source) — pass \
                 --no-journal-replay for the state of the checkpoint",
                recovery.inodes
            ))?)?;
        }
        if recovery.damaged != 0 {
            self.add_notice(&try_format(format_args!(
                "{} file(s) or name(s) that fsync wrote after the last checkpoint are damaged and \
                 were not recovered",
                recovery.damaged
            ))?)?;
        }
        Ok(())
    }

    fn report_fscrypt(&mut self) -> FsResult<()> {
        for notice in census::notices(&self.format.volume)? {
            try_push(&mut self.notices, notice)?;
        }
        Ok(())
    }
}

/// Registers the keys. An error names a key by its position, because nothing else about
/// it is safe to show.
fn register_keys<R>(volume: &mut F2fs<R>, specs: &[FscryptKeySpec]) -> FsResult<()> {
    for (index, spec) in specs.iter().enumerate() {
        let position = index + 1;
        let rejected = |source| F2fsOpenError::FscryptKey { position, source };
        let key = FscryptMasterKey::from_bytes(spec.key())
            .map_err(|error| rejected(F2fsError::from(error)))?;
        if let Some(descriptor) = spec.descriptor() {
            volume
                .add_fscrypt_v1_key(FscryptKeyDescriptor(descriptor), key)
                .map_err(rejected)?;
            continue;
        }
        let identifier = volume.add_fscrypt_v2_key(key).map_err(rejected)?;
        debug!(
            key = position,
            identifier = %FscryptKeyRef::Identifier(identifier.0),
            "registered an fscrypt master key"
        );
    }
    Ok(())
}

impl<R: ReadAt> F2fsFormat<R> {
    /// Finds `name` in a directory. Without the key of the directory, a name that is
    /// not there can exist in its encrypted form, so the error asks for the key.
    fn lookup(&self, directory: u32, name: &[u8]) -> Result<u32, F2fsError> {
        match self.volume.lookup(directory, name) {
            Ok(entry) => Ok(entry.inode()),
            Err(F2fsError::NotFound) => Err(self.reason_for_absence(directory)?),
            Err(error) => Err(error),
        }
    }

    /// Reads the metadata of an entry. If its inode is damaged, only the type of the
    /// directory entry is known.
    fn describe(
        &self,
        number: u32,
        file_type: F2fsFileType,
    ) -> FsResult<(FsMetadata, FsEntryFlags)> {
        let (metadata, is_linked) = match self.volume.inode(number) {
            Ok(inode) => (metadata_of(&inode), inode.links() > 1),
            Err(F2fsError::OutOfMemory) => return Err(FsError::OutOfMemory),
            Err(_) => (metadata_of_type(file_type), false),
        };
        let mut flags = link_flags(metadata.is_symlink);
        flags.set(FsEntryFlags::HARD_LINK, is_linked && !metadata.is_dir);
        Ok((metadata, flags))
    }

    #[inline(never)]
    fn reason_for_absence(&self, directory: u32) -> Result<F2fsError, F2fsError> {
        let policy = self.volume.fscrypt_policy(directory)?;
        let Some(policy) = policy.filter(|policy| !self.volume.has_fscrypt_key(policy)) else {
            return Ok(F2fsError::NotFound);
        };
        let Some(key) = key_reference(&policy) else {
            return Ok(F2fsError::NotFound);
        };
        Ok(F2fsError::MissingFscryptKey {
            inode: directory,
            policy_kind: try_format(format_args!("{:?}", policy.kind))?,
            key_ref: try_format(format_args!("{key}"))?,
        })
    }
}

impl<R: ReadAt> Format for F2fsFormat<R> {
    /// An inode number.
    type Node = u32;
    type Stream = F2fsFile;
    type Error = F2fsError;

    fn resolve(&self, path: &str) -> FsResult<u32> {
        let mut inode = F2FS_ROOT_INODE;
        for name in posix_components(path)? {
            inode = self.lookup(inode, name.as_bytes()).at(path)?;
        }
        Ok(inode)
    }

    fn kind(&self, node: &u32, path: &str) -> FsResult<NodeKind> {
        Ok(match self.volume.inode(*node).at(path)?.file_type() {
            F2fsFileType::Directory => NodeKind::Directory,
            F2fsFileType::Regular => NodeKind::File,
            _ => NodeKind::Other,
        })
    }

    fn metadata(&self, node: &u32, path: &str) -> FsResult<FsMetadata> {
        Ok(metadata_of(&self.volume.inode(*node).at(path)?))
    }

    /// An entry whose inode is damaged only has the kind that the directory states.
    fn list(&self, node: &u32, path: &str) -> FsResult<Vec<FsEntry>> {
        let names = self.volume.read_dir(*node).at(path)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(names.len())
            .map_err(OutOfMemory::from)?;
        for name in names {
            let number = name.inode();
            let (metadata, flags) = self.describe(number, name.file_type())?;
            entries.push(FsEntry {
                name: string_from_bytes(name.into_name())?,
                flags,
                file_id: Some(u64::from(number)),
                metadata,
            });
        }
        Ok(entries)
    }

    fn list_from(
        &self,
        node: &u32,
        path: &str,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> Option<FsResult<ListOutcome>> {
        Some(self.list_names(*node, path, from, detail, visit))
    }

    fn details(&self, node: &u32, path: &str, _want: DetailMask) -> FsResult<FsDetails> {
        Ok(details::of(&self.volume.inode(*node).at(path)?))
    }

    fn list_attributes(
        &self,
        node: &u32,
        path: &str,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        self.list_xattrs(*node, path, visit)
    }

    fn read_attribute(
        &self,
        node: &u32,
        path: &str,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        self.read_xattr(*node, path, name, offset, buffer)
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume(self.volume.superblock())?)
    }

    fn open_stream(&self, node: &u32, path: &str) -> FsResult<F2fsFile> {
        let file = self.volume.open_file(*node).at(path)?;
        if file.inode().file_type() != F2fsFileType::Regular {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        Ok(file)
    }

    fn length(_node: &u32, stream: &F2fsFile) -> u64 {
        stream.inode().size()
    }

    fn read_at(
        &self,
        _node: &u32,
        stream: &F2fsFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, F2fsError> {
        stream.read_at(&self.volume, offset, buffer)
    }

    fn read_link(&self, node: &u32, path: &str) -> FsResult<Vec<u8>> {
        if self.volume.inode(*node).at(path)?.file_type() != F2fsFileType::SymbolicLink {
            return Err(FsError::with_path(FsError::InvalidPath, path));
        }
        self.volume.read_link(*node).at(path)
    }

    /// Reads the node address table, and then the inodes and the directories in the
    /// order of the disk. The progress is the number of blocks, without a total.
    ///
    /// The quota files are system files in the root with a name in angle brackets. A
    /// file without a name is an orphan.
    fn tree(&self, progress: &mut dyn Progress) -> Option<FsResult<FsTree>> {
        Some(tree::read(&self.volume, progress))
    }

    fn total_size(&self) -> Option<u64> {
        let superblock = self.volume.superblock();
        superblock
            .block_count()
            .checked_mul(u64::from(superblock.block_size()))
    }

    fn free_space(&self) -> Option<u64> {
        let blocks = self.volume.checkpoint().free_block_count();
        blocks.checked_mul(u64::from(self.volume.superblock().block_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(self.volume.superblock().uuid()).ok()
    }
}

/// Driver for read-only F2FS volumes, also over several devices.
#[derive(Clone, Copy, Debug, Default)]
pub struct F2fsDriver;

/// Returns the view that the options select.
fn view_of(options: &FilesystemOpenOptions) -> F2fsView {
    if options.journal_replay() {
        F2fsView::Recovered
    } else {
        F2fsView::Checkpoint
    }
}

impl FilesystemDriver for F2fsDriver {
    fn name(&self) -> &'static str {
        NAME
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::F2fs
    }

    fn discover_members(
        &self,
        member: &DeviceMember,
        detected: DetectedBootSector,
    ) -> FsResult<Option<FilesystemMemberDiscovery>> {
        if !self.supports(detected) {
            return Ok(None);
        }
        members::discover(member).map(Some)
    }

    fn recognize_member(
        &self,
        primary: &DeviceMember,
        candidate: &DeviceMember,
    ) -> FsResult<Option<FilesystemMemberId>> {
        members::recognize(primary, candidate)
    }

    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        F2fsFilesystem::new(reader)?.boxed()
    }

    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_root(NAME, options)?;
        reject_unsupported_recovery(NAME, options)?;
        let mut readers = Vec::new();
        try_push(&mut readers, Some(reader))?;
        members::open(members::Assembly::new(readers)?, options)
    }

    fn open_devices(
        &self,
        devices: DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.open_devices_with_options(devices, detected, &FilesystemOpenOptions::new())
    }

    fn open_devices_with_options(
        &self,
        devices: DeviceSet,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_root(NAME, options)?;
        reject_unsupported_recovery(NAME, options)?;
        members::open(members::Assembly::from_set(devices)?, options)
    }
}
