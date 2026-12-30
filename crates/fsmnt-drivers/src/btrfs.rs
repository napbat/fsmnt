//! Read-only Btrfs adapter over the no_std-capable `fs-btrfs` parser.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use fs_btrfs::{
    Btrfs, BtrfsDeviceSource, BtrfsDirEntry, BtrfsEntry, BtrfsError, BtrfsFile, BtrfsFileType,
    BtrfsInode, BtrfsTimestamp, BtrfsZone, BtrfsZoneCondition, BtrfsZoneType, BtrfsZonedDevice,
    ZONED_SUPERBLOCK_LOG_OFFSETS, probe_zoned_superblock,
};
use fsmnt_core::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem,
};
use fsmnt_device::{
    BlockZone, BlockZoneCondition, BlockZoneType, DetectedBootSector, DeviceMember, DeviceReader,
    DeviceSet, FilesystemDriver, FilesystemMemberDiscovery, FilesystemMemberId,
    FilesystemOpenOptions, FilesystemRoot, reject_unsupported_recovery,
};
use tracing::debug;

use crate::adapter::{PathCache, string_from_bytes};
use crate::identity;

fn map_btrfs_error(error: BtrfsError, path: &str) -> FsError {
    match error {
        BtrfsError::Io(error) => FsError::Io(error),
        BtrfsError::NotFound => FsError::NotFound(path.to_string()),
        BtrfsError::NotADirectory => FsError::NotADirectory(path.to_string()),
        BtrfsError::NotAFile => FsError::NotAFile(path.to_string()),
        other => FsError::Filesystem(other.to_string()),
    }
}

fn btrfs_zoned_device(member: &DeviceMember) -> FsResult<Option<BtrfsZonedDevice>> {
    let Some(reporter) = member.zone_reporter() else {
        return Ok(None);
    };
    let zone_size = reporter.zone_size();
    let pair_size = zone_size
        .checked_mul(2)
        .ok_or_else(|| FsError::Filesystem("Btrfs zone-pair size overflowed".to_string()))?;
    let mut zones = Vec::new();
    for log_start in ZONED_SUPERBLOCK_LOG_OFFSETS {
        let pair_end = log_start
            .checked_add(pair_size)
            .ok_or_else(|| FsError::Filesystem("Btrfs zone-pair offset overflowed".to_string()))?;
        if member.length() != u64::MAX && pair_end > member.length() {
            continue;
        }
        let zone_entries = reporter.report_zones(log_start, 2).map_err(FsError::Io)?;
        if zone_entries.is_empty() && log_start != 0 {
            continue;
        }
        if zone_entries.len() != 2 {
            return Err(FsError::Filesystem(format!(
                "Btrfs superblock log at {log_start:#x} requires two zones, got {}",
                zone_entries.len()
            )));
        }
        zones.extend(zone_entries.into_iter().map(convert_zone));
    }
    BtrfsZonedDevice::new(zone_size, zones)
        .map(Some)
        .map_err(|error| map_btrfs_error(error, "<zones>"))
}

fn convert_zone(zone: BlockZone) -> BtrfsZone {
    BtrfsZone::new(
        zone.start(),
        zone.length(),
        zone.capacity(),
        zone.write_pointer(),
        match zone.zone_type() {
            BlockZoneType::Conventional => BtrfsZoneType::Conventional,
            BlockZoneType::SequentialWriteRequired => BtrfsZoneType::SequentialWriteRequired,
            BlockZoneType::SequentialWritePreferred => BtrfsZoneType::SequentialWritePreferred,
        },
        match zone.condition() {
            BlockZoneCondition::NotWritePointer => BtrfsZoneCondition::NotWritePointer,
            BlockZoneCondition::Empty => BtrfsZoneCondition::Empty,
            BlockZoneCondition::ImplicitOpen => BtrfsZoneCondition::ImplicitOpen,
            BlockZoneCondition::ExplicitOpen => BtrfsZoneCondition::ExplicitOpen,
            BlockZoneCondition::Closed => BtrfsZoneCondition::Closed,
            BlockZoneCondition::Active => BtrfsZoneCondition::Active,
            BlockZoneCondition::ReadOnly => BtrfsZoneCondition::ReadOnly,
            BlockZoneCondition::Full => BtrfsZoneCondition::Full,
            BlockZoneCondition::Offline => BtrfsZoneCondition::Offline,
        },
    )
}

fn btrfs_device_sources(
    devices: DeviceSet,
) -> FsResult<Vec<BtrfsDeviceSource<Box<dyn DeviceReader>>>> {
    let mut sources = Vec::with_capacity(devices.len());
    for member in devices.into_members() {
        let zoned = btrfs_zoned_device(&member)?;
        let mut source = BtrfsDeviceSource::new(member.into_reader());
        if let Some(zoned) = zoned {
            source = source.with_zoned_device(zoned);
        }
        sources.push(source);
    }
    Ok(sources)
}

fn btrfs_member_id(device_id: u64, device_uuid: &[u8; 16]) -> FilesystemMemberId {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&device_id.to_le_bytes());
    bytes.extend_from_slice(device_uuid);
    FilesystemMemberId::new(bytes)
}

fn inspect_btrfs_member(
    member: &mut DeviceMember,
    zoned: Option<BtrfsZonedDevice>,
) -> FsResult<FilesystemMemberDiscovery> {
    let original_position = member.reader_mut().stream_position()?;
    let parsed = {
        let mut source = BtrfsDeviceSource::new(member.reader_mut());
        if let Some(zoned) = zoned {
            source = source.with_zoned_device(zoned);
        }
        let mut volume = Btrfs::from_device_sources(vec![source])
            .map_err(|error| map_btrfs_error(error, "<member discovery>"))?;
        let inspected = btrfs_member_id(
            volume.superblock().device_id(),
            volume.superblock().device_uuid(),
        );
        let required = volume
            .discover_device_identities()
            .map_err(|error| map_btrfs_error(error, "<member discovery>"))?
            .into_iter()
            .map(|identity| btrfs_member_id(identity.device_id(), &identity.device_uuid()))
            .collect();
        Ok(FilesystemMemberDiscovery::new(
            DetectedBootSector::Btrfs,
            inspected,
            required,
        ))
    };
    let restored = member
        .reader_mut()
        .seek(SeekFrom::Start(original_position))
        .map(|_| ())
        .map_err(FsError::Io);
    match (parsed, restored) {
        (Ok(discovery), Ok(())) => Ok(discovery),
        (Err(error), _) | (Ok(_), Err(error)) => Err(error),
    }
}

fn canonicalise_btrfs_path(path: &str) -> Vec<&str> {
    let mut components = Vec::new();
    for component in path
        .trim_start_matches('/')
        .split('/')
        .filter(|component| !component.is_empty())
    {
        match component {
            "." => {}
            ".." => {
                components.pop();
            }
            name => components.push(name),
        }
    }
    components
}

fn timestamp_to_utc(timestamp: BtrfsTimestamp) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(timestamp.seconds(), timestamp.nanoseconds())
}

fn metadata_of(inode: &BtrfsInode) -> FsMetadata {
    let is_dir = inode.file_type().is_directory();
    FsMetadata {
        size: if is_dir { 0 } else { inode.size() },
        is_dir,
        created: timestamp_to_utc(inode.created()),
        modified: timestamp_to_utc(inode.modified()),
        accessed: timestamp_to_utc(inode.accessed()),
        readonly: inode.mode() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

fn entry_flags(file_type: BtrfsFileType, inode: &BtrfsInode) -> FsEntryFlags {
    let mut flags = FsEntryFlags::empty();
    if file_type.is_symbolic_link() {
        flags.insert(FsEntryFlags::REPARSE_POINT);
    }
    if inode.link_count() > 1 {
        flags.insert(FsEntryFlags::HARD_LINK);
    }
    flags
}

/// A raw Btrfs volume exposed through [`TargetFilesystem`].
pub struct BtrfsFilesystem<R: fs_btrfs::io::Read + fs_btrfs::io::Seek> {
    volume: Btrfs<R>,
    root: BtrfsEntry,
    resolved: PathCache<CachedBtrfsTarget>,
}

impl<R: fs_btrfs::io::Read + fs_btrfs::io::Seek> std::fmt::Debug for BtrfsFilesystem<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BtrfsFilesystem")
            .field("volume", &self.volume)
            .finish_non_exhaustive()
    }
}

struct CachedBtrfsTarget {
    entry: BtrfsEntry,
    inode: Option<BtrfsInode>,
    file: Option<BtrfsFile>,
}

impl CachedBtrfsTarget {
    const fn new(entry: BtrfsEntry) -> Self {
        Self {
            entry,
            inode: None,
            file: None,
        }
    }
}

impl<R: fs_btrfs::io::Read + fs_btrfs::io::Seek> BtrfsFilesystem<R> {
    /// Open and fully bootstrap one Btrfs device.
    ///
    /// # Errors
    ///
    /// Returns an error when the superblock, chunk mapping, root tree, default
    /// subvolume, or root inode cannot be read and validated.
    pub fn new(reader: R) -> FsResult<Self> {
        Self::new_with_root(reader, &FilesystemRoot::Default)
    }

    /// Open one Btrfs device and select the mounted filesystem root.
    ///
    /// # Errors
    ///
    /// Returns an error when the volume cannot be bootstrapped or the selected
    /// root does not exist or is not meaningful for Btrfs.
    pub fn new_with_root(reader: R, root: &FilesystemRoot) -> FsResult<Self> {
        Self::from_volume(
            Btrfs::new(reader).map_err(|error| map_btrfs_error(error, "<open>"))?,
            root,
        )
    }

    /// Open and fully bootstrap every member of a Btrfs filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error for missing, duplicate, foreign, unreadable, or
    /// structurally invalid device members.
    pub fn from_devices(readers: Vec<R>) -> FsResult<Self> {
        Self::from_devices_with_root(readers, &FilesystemRoot::Default)
    }

    /// Open all Btrfs members and select the mounted filesystem root.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid members, bootstrap failures, or an absent
    /// or incompatible root selection.
    pub fn from_devices_with_root(readers: Vec<R>, root: &FilesystemRoot) -> FsResult<Self> {
        Self::from_volume(
            Btrfs::from_devices(readers).map_err(|error| map_btrfs_error(error, "<open>"))?,
            root,
        )
    }

    /// Open Btrfs members carrying explicit conventional or zoned geometry.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid member geometry, bootstrap failures, or an
    /// absent default root.
    pub fn from_device_sources(sources: Vec<BtrfsDeviceSource<R>>) -> FsResult<Self> {
        Self::from_device_sources_with_root(sources, &FilesystemRoot::Default)
    }

    /// Open Btrfs members carrying explicit source geometry and select a root.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid members, bootstrap failures, or an absent
    /// or incompatible root selection.
    pub fn from_device_sources_with_root(
        sources: Vec<BtrfsDeviceSource<R>>,
        root: &FilesystemRoot,
    ) -> FsResult<Self> {
        Self::from_volume(
            Btrfs::from_device_sources(sources)
                .map_err(|error| map_btrfs_error(error, "<open>"))?,
            root,
        )
    }

    fn from_volume(mut volume: Btrfs<R>, root: &FilesystemRoot) -> FsResult<Self> {
        volume
            .initialize()
            .map_err(|error| map_btrfs_error(error, "<bootstrap>"))?;
        if let Some(recovery) = volume.recovery() {
            debug!(
                backup_slot = recovery.backup_slot(),
                generation = recovery.generation(),
                backup_chunk_tree = recovery.used_backup_chunk_tree(),
                "the current Btrfs superblock roots were unusable; bootstrapped from a backup root"
            );
        }
        let entry = match root {
            FilesystemRoot::Default => volume.root(),
            FilesystemRoot::TopLevel => volume.top_level_root(),
            FilesystemRoot::Id(tree_id) => volume.subvolume_root(*tree_id),
            FilesystemRoot::Path(path) => {
                let components = canonicalise_btrfs_path(path);
                volume.subvolume_at_path(components.iter().map(|component| component.as_bytes()))
            }
            FilesystemRoot::Index(_) | FilesystemRoot::Name(_) | FilesystemRoot::Role(_) => {
                return Err(FsError::Filesystem(format!(
                    "Btrfs does not support root selector {root:?}"
                )));
            }
        }
        .map_err(|error| map_btrfs_error(error, "<subvolume>"))?;
        debug!(
            selector = ?root,
            tree_id = entry.tree_id(),
            object_id = entry.object_id(),
            sector_size = volume.superblock().sector_size(),
            node_size = volume.superblock().node_size(),
            devices = volume.superblock().num_devices(),
            size_bytes = volume.superblock().total_bytes(),
            "opened a Btrfs volume"
        );
        Ok(Self {
            volume,
            root: entry,
            resolved: PathCache::new(),
        })
    }

    /// Access the format parser.
    #[must_use]
    pub const fn volume(&self) -> &Btrfs<R> {
        &self.volume
    }

    /// Root selected for this mounted view.
    #[must_use]
    pub const fn selected_root(&self) -> BtrfsEntry {
        self.root
    }

    fn resolve(&mut self, path: &str) -> FsResult<BtrfsEntry> {
        if let Some(cached) = self.resolved.get(path) {
            return Ok(cached.entry);
        }
        let components = canonicalise_btrfs_path(path);
        let entry = self
            .volume
            .resolve_path_from(
                self.root,
                components.iter().map(|component| component.as_bytes()),
            )
            .map_err(|error| map_btrfs_error(error, path))?;
        self.resolved.insert(path, CachedBtrfsTarget::new(entry));
        Ok(entry)
    }

    fn inode_at(&mut self, path: &str) -> FsResult<BtrfsInode> {
        let entry = self.resolve(path)?;
        if let Some(inode) = self
            .resolved
            .get(path)
            .and_then(|cached| cached.inode.clone())
        {
            return Ok(inode);
        }
        let inode = self
            .volume
            .inode(entry)
            .map_err(|error| map_btrfs_error(error, path))?;
        if let Some(cached) = self.resolved.get_mut(path) {
            cached.inode = Some(inode.clone());
        }
        Ok(inode)
    }

    fn cache_file(&mut self, path: &str) -> FsResult<()> {
        let entry = self.resolve(path)?;
        if self
            .resolved
            .get(path)
            .is_some_and(|cached| cached.file.is_some())
        {
            return Ok(());
        }
        let file = self
            .volume
            .open_file(entry)
            .map_err(|error| map_btrfs_error(error, path))?;
        let cached = self
            .resolved
            .get_mut(path)
            .ok_or_else(|| FsError::Filesystem("Btrfs path cache was not populated".to_string()))?;
        cached.file = Some(file);
        Ok(())
    }

    fn directory_entry(
        &mut self,
        parent: &Path,
        raw: BtrfsDirEntry,
        source_path: &str,
    ) -> FsResult<FsEntry> {
        let entry = raw.entry();
        let inode = self
            .volume
            .inode(entry)
            .map_err(|error| map_btrfs_error(error, source_path))?;
        let name = string_from_bytes(raw.into_name());
        Ok(FsEntry {
            path: parent.join(&name),
            name,
            flags: entry_flags(inode.file_type(), &inode),
            file_id: Some(entry.object_id()),
            metadata: metadata_of(&inode),
        })
    }

    fn read_directory_entry(
        &mut self,
        path: &str,
        directory: BtrfsEntry,
    ) -> FsResult<Vec<FsEntry>> {
        let raw_entries = self
            .volume
            .read_dir(directory)
            .map_err(|error| map_btrfs_error(error, path))?;
        let normalized = canonicalise_btrfs_path(path).join("/");
        let parent = if normalized.is_empty() {
            PathBuf::from("/")
        } else {
            PathBuf::from(normalized)
        };
        raw_entries
            .into_iter()
            .map(|entry| self.directory_entry(&parent, entry, path))
            .collect()
    }
}

impl<R: fs_btrfs::io::Read + fs_btrfs::io::Seek + Send> TargetFilesystem for BtrfsFilesystem<R> {
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let inode = self.inode_at(path)?;
        let metadata = metadata_of(&inode);
        if metadata.is_dir {
            let cached = self.resolved.take(path).ok_or_else(|| {
                FsError::Filesystem("Btrfs path cache was not populated".to_string())
            })?;
            Ok(OpenedTarget::directory(path, metadata, cached))
        } else {
            self.cache_file(path)?;
            let cached = self.resolved.take(path).ok_or_else(|| {
                FsError::Filesystem("Btrfs file cache was not populated".to_string())
            })?;
            Ok(OpenedTarget::file(path, metadata, cached))
        }
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let path = file.path().to_string();
        let cached = file.context_mut::<CachedBtrfsTarget>().ok_or_else(|| {
            FsError::Filesystem("Btrfs received a foreign file handle".to_string())
        })?;
        let stream = cached
            .file
            .as_mut()
            .ok_or_else(|| FsError::Filesystem("Btrfs open file has no data stream".to_string()))?;
        stream
            .read_at(&mut self.volume, offset, buffer)
            .map_err(|error| map_btrfs_error(error, &path))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let path = directory.path().to_string();
        let entry = directory
            .context_mut::<CachedBtrfsTarget>()
            .ok_or_else(|| {
                FsError::Filesystem("Btrfs received a foreign directory handle".to_string())
            })?
            .entry;
        self.read_directory_entry(&path, entry)
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        self.cache_file(path)?;
        let file = self
            .resolved
            .get_mut(path)
            .and_then(|cached| cached.file.as_mut())
            .ok_or_else(|| FsError::Filesystem("Btrfs file cache was not populated".to_string()))?;
        file.read_all(&mut self.volume)
            .map_err(|error| map_btrfs_error(error, path))
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.cache_file(path)?;
        let file = self
            .resolved
            .get_mut(path)
            .and_then(|cached| cached.file.as_mut())
            .ok_or_else(|| FsError::Filesystem("Btrfs file cache was not populated".to_string()))?;
        file.read_at(&mut self.volume, offset, buffer)
            .map_err(|error| map_btrfs_error(error, path))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        match self.resolve(path) {
            Ok(_) => Ok(true),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(metadata.is_dir),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(!metadata.is_dir),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        let inode = self.inode_at(path)?;
        Ok(metadata_of(&inode))
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        let directory = self.resolve(path)?;
        self.read_directory_entry(path, directory)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.volume.superblock().total_bytes())
    }

    fn free_space(&mut self) -> Option<u64> {
        Some(
            self.volume
                .superblock()
                .total_bytes()
                .saturating_sub(self.volume.superblock().bytes_used()),
        )
    }

    fn volume_uuid(&self) -> Option<String> {
        Some(identity::uuid(self.volume.superblock().fsid()))
    }
}

/// Driver for read-only Btrfs volumes, including native multi-device layouts.
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsDriver;

impl FilesystemDriver for BtrfsDriver {
    fn name(&self) -> &'static str {
        "btrfs"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Btrfs
    }

    fn probe_devices(
        &self,
        devices: &mut DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Option<DetectedBootSector>> {
        if self.supports(detected) {
            return Ok(Some(DetectedBootSector::Btrfs));
        }
        if detected != DetectedBootSector::Unknown {
            return Ok(None);
        }
        let Some(zoned) = btrfs_zoned_device(devices.primary())? else {
            return Ok(None);
        };
        match probe_zoned_superblock(devices.primary_mut().reader_mut(), &zoned) {
            Ok(true) => Ok(Some(DetectedBootSector::Btrfs)),
            Ok(false) | Err(BtrfsError::ZonedSuperblockNotFound) => Ok(None),
            Err(error) => Err(map_btrfs_error(error, "<probe>")),
        }
    }

    fn discover_members(
        &self,
        member: &mut DeviceMember,
        detected: DetectedBootSector,
    ) -> FsResult<Option<FilesystemMemberDiscovery>> {
        if detected != DetectedBootSector::Btrfs && detected != DetectedBootSector::Unknown {
            return Ok(None);
        }
        let zoned = btrfs_zoned_device(member)?;
        if detected == DetectedBootSector::Unknown {
            let Some(zoned_device) = zoned.as_ref() else {
                return Ok(None);
            };
            match probe_zoned_superblock(member.reader_mut(), zoned_device) {
                Ok(true) => {}
                Ok(false) | Err(BtrfsError::ZonedSuperblockNotFound) => return Ok(None),
                Err(error) => return Err(map_btrfs_error(error, "<member discovery>")),
            }
        }
        inspect_btrfs_member(member, zoned).map(Some)
    }

    fn open(
        &self,
        reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Ok(Box::new(BtrfsFilesystem::new(reader)?))
    }

    fn open_with_options(
        &self,
        reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        Ok(Box::new(BtrfsFilesystem::new_with_root(
            reader,
            options.root(),
        )?))
    }

    fn open_devices(
        &self,
        devices: DeviceSet,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Ok(Box::new(BtrfsFilesystem::from_device_sources(
            btrfs_device_sources(devices)?,
        )?))
    }

    fn open_devices_with_options(
        &self,
        devices: DeviceSet,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        Ok(Box::new(BtrfsFilesystem::from_device_sources_with_root(
            btrfs_device_sources(devices)?,
            options.root(),
        )?))
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use fsmnt_testkit::{CountingReader, Cursor, read_optional_fixture};

    use super::*;

    struct StaticZoneReporter {
        zones: Vec<BlockZone>,
    }

    impl fsmnt_device::BlockZoneReporter for StaticZoneReporter {
        fn zone_size(&self) -> u64 {
            fs_btrfs::MIN_ZONE_SIZE
        }

        fn report_zones(&self, start: u64, maximum: usize) -> io::Result<Vec<BlockZone>> {
            Ok(self
                .zones
                .iter()
                .copied()
                .filter(|zone| zone.start() >= start)
                .take(maximum)
                .collect())
        }
    }

    fn empty_zoned_member() -> DeviceMember {
        let zone_size = fs_btrfs::MIN_ZONE_SIZE;
        let reporter = StaticZoneReporter {
            zones: vec![
                BlockZone::new(
                    0,
                    zone_size,
                    zone_size,
                    0,
                    BlockZoneType::SequentialWriteRequired,
                    BlockZoneCondition::Empty,
                ),
                BlockZone::new(
                    zone_size,
                    zone_size,
                    zone_size,
                    zone_size,
                    BlockZoneType::SequentialWriteRequired,
                    BlockZoneCondition::Empty,
                ),
            ],
        };
        DeviceMember::new(
            fsmnt_device::SourceMemberId::Synthetic("zoned".to_string()),
            Box::new(std::io::Cursor::new(vec![
                0_u8;
                usize::try_from(2 * zone_size)
                    .expect(
                        "test image size fits usize"
                    )
            ])),
            2 * zone_size,
            4096,
        )
        .expect("device member")
        .with_zone_reporter(Box::new(reporter))
    }

    #[test]
    fn driver_supports_only_btrfs() {
        let driver = BtrfsDriver;
        crate::test_support::assert_supports_exactly(&driver, &[DetectedBootSector::Btrfs]);
    }

    #[test]
    fn driver_name_is_stable() {
        assert_eq!(BtrfsDriver.name(), "btrfs");
    }

    #[test]
    fn path_resolution_preserves_btrfs_filename_bytes() {
        assert_eq!(
            canonicalise_btrfs_path("/a\\b/C:literal/./child/../tail"),
            ["a\\b", "C:literal", "tail"]
        );
    }

    #[test]
    fn invalid_superblock_is_reported_before_bootstrap() {
        let reader = Box::new(std::io::Cursor::new(vec![0_u8; 0x1_1000]));
        let Err(error) = BtrfsDriver.open(reader, DetectedBootSector::Btrfs) else {
            panic!("zeroed superblock must fail");
        };

        assert!(error.to_string().contains("invalid Btrfs magic"), "{error}");
    }

    #[test]
    fn adjacent_positioned_reads_reuse_the_extent_map() {
        let Some(image) = read_optional_fixture(
            env!("CARGO_MANIFEST_DIR"),
            "../formats/fs-btrfs/testdata/btrfs-basic.img",
        ) else {
            return;
        };
        let reader = CountingReader::new(Cursor::new(image));
        let mut filesystem = BtrfsFilesystem::new(reader).expect("tracked Btrfs fixture must open");
        filesystem.volume.reader_mut().reset_stats();

        let mut first = [0_u8; 5];
        filesystem
            .read_at("hello.txt", 0, &mut first)
            .expect("opening read");
        let opening = filesystem.volume.reader().stats();

        filesystem.volume.reader_mut().reset_stats();
        let mut second = [0_u8; 5];
        filesystem
            .read_at("hello.txt", 5, &mut second)
            .expect("adjacent read");
        let cached = filesystem.volume.reader().stats();

        assert_eq!(&first, b"hello");
        assert_eq!(&second, b" from");
        assert!(opening.read_calls() > cached.read_calls());
        assert_eq!(cached.read_calls(), 0, "the inline extent stays detached");
        assert_eq!(cached.seek_calls(), 0, "the tree is not walked again");
    }

    #[test]
    fn open_handles_keep_independent_extent_state() {
        let Some(image) = read_optional_fixture(
            env!("CARGO_MANIFEST_DIR"),
            "../formats/fs-btrfs/testdata/btrfs-basic.img",
        ) else {
            return;
        };
        let mut filesystem =
            BtrfsFilesystem::new(Cursor::new(image)).expect("tracked Btrfs fixture must open");
        let mut first = filesystem
            .open("hello.txt")
            .expect("first open")
            .into_file()
            .expect("regular file");
        let mut second = filesystem
            .open("hello.txt")
            .expect("second open")
            .into_file()
            .expect("regular file");

        let mut later = [0_u8; 5];
        let mut earlier = [0_u8; 5];
        filesystem
            .read_open_file(&mut second, 5, &mut later)
            .expect("second handle read");
        filesystem
            .read_open_file(&mut first, 0, &mut earlier)
            .expect("first handle read");
        assert_eq!(&later, b" from");
        assert_eq!(&earlier, b"hello");
    }

    #[test]
    fn generic_zone_report_maps_to_btrfs_geometry() {
        let member = empty_zoned_member();
        let zoned = btrfs_zoned_device(&member)
            .expect("map zone report")
            .expect("zoned source");
        assert_eq!(zoned.zone_size(), fs_btrfs::MIN_ZONE_SIZE);
        assert_eq!(zoned.zones().len(), 2);
        assert_eq!(
            zoned.zones()[0].zone_type(),
            BtrfsZoneType::SequentialWriteRequired
        );
        assert_eq!(zoned.zones()[1].condition(), BtrfsZoneCondition::Empty);
    }

    #[test]
    fn empty_zoned_log_does_not_claim_an_unknown_device() {
        let mut devices = DeviceSet::new(empty_zoned_member());
        assert!(
            BtrfsDriver
                .probe_devices(&mut devices, DetectedBootSector::Unknown)
                .expect("probe empty zoned source")
                .is_none()
        );
    }
}
