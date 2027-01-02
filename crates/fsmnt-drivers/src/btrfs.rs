//! Read-only Btrfs adapter over the no_std-capable `fs-btrfs` parser.

mod tree;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_btrfs::{
    Btrfs, BtrfsDeviceSource, BtrfsEntry, BtrfsError, BtrfsFile, BtrfsFileType, BtrfsInode,
    BtrfsMembers, BtrfsTimestamp, BtrfsZone, BtrfsZoneCondition, BtrfsZoneType, BtrfsZonedDevice,
    ZONED_SUPERBLOCK_LOG_OFFSETS, probe_zoned_superblock,
};
use fsmnt_device::{
    BlockZone, BlockZoneCondition, BlockZoneType, DetectedBootSector, DeviceMember, DeviceSet,
};
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemMemberDiscovery, FilesystemMemberId, FilesystemOpenOptions,
    FilesystemRoot, OpenError, reject_unsupported_recovery,
};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_push};
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, FsTree, Progress, TargetFilesystem,
};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, NodeKind, link_flags, posix_components,
    read_link_target, string_from_bytes,
};
use crate::identity;

/// The name of the driver.
const NAME: &str = "btrfs";

impl FormatError for BtrfsError {
    fn at(self, path: &str) -> FsError {
        match self {
            Self::Io(error) => FsError::Io(error),
            Self::NotFound => FsError::with_path(FsError::NotFound, path),
            Self::NotADirectory => FsError::with_path(FsError::NotADirectory, path),
            Self::NotAFile => FsError::with_path(FsError::NotAFile, path),
            Self::Cancelled => FsError::Cancelled,
            Self::OutOfMemory => FsError::OutOfMemory,
            error => FsError::format(error),
        }
    }
}

fn btrfs_zoned_device(member: &DeviceMember) -> FsResult<Option<BtrfsZonedDevice>> {
    let Some(reporter) = member.zone_reporter() else {
        return Ok(None);
    };
    let zone_size = reporter.zone_size();
    let pair_size = zone_size
        .checked_mul(2)
        .ok_or(BtrfsError::IntegerOverflow)
        .at("/")?;
    let mut zones = Vec::new();
    for log_start in ZONED_SUPERBLOCK_LOG_OFFSETS {
        let pair_end = log_start
            .checked_add(pair_size)
            .ok_or(BtrfsError::IntegerOverflow)
            .at("/")?;
        if member.length() != u64::MAX && pair_end > member.length() {
            continue;
        }
        let zone_entries = reporter.report_zones(log_start, 2)?;
        if zone_entries.is_empty() && log_start != 0 {
            continue;
        }
        if zone_entries.len() != 2 {
            return Err(BtrfsError::InvalidZoneGeometry { start: log_start }.at("/"));
        }
        for zone in zone_entries {
            try_push(&mut zones, convert_zone(zone))?;
        }
    }
    BtrfsZonedDevice::new(zone_size, zones).map(Some).at("/")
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

fn btrfs_device_sources(devices: DeviceSet) -> FsResult<Vec<BtrfsDeviceSource<Box<dyn ReadAt>>>> {
    let members = devices.into_members()?;
    let mut sources = Vec::new();
    sources
        .try_reserve_exact(members.len())
        .map_err(OutOfMemory::from)?;
    for member in members {
        let zoned = btrfs_zoned_device(&member)?;
        let mut source = BtrfsDeviceSource::new(member.into_reader());
        if let Some(zoned) = zoned {
            source = source.with_zoned_device(zoned);
        }
        sources.push(source);
    }
    Ok(sources)
}

fn btrfs_member_id(
    device_id: u64,
    device_uuid: &[u8; 16],
) -> Result<FilesystemMemberId, OutOfMemory> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(24)?;
    bytes.extend_from_slice(&device_id.to_le_bytes());
    bytes.extend_from_slice(device_uuid);
    Ok(FilesystemMemberId::new(bytes))
}

fn inspect_btrfs_member(
    member: &DeviceMember,
    zoned: Option<BtrfsZonedDevice>,
) -> FsResult<FilesystemMemberDiscovery> {
    let mut source = BtrfsDeviceSource::new(member);
    if let Some(zoned) = zoned {
        source = source.with_zoned_device(zoned);
    }
    let mut sources = Vec::new();
    try_push(&mut sources, source)?;
    let mut members = BtrfsMembers::from_device_sources(sources).at("/")?;
    let superblock = members.superblock();
    let inspected = btrfs_member_id(superblock.device_id(), superblock.device_uuid())?;
    let mut required = Vec::new();
    for identity in members.discover_device_identities().at("/")? {
        let id = btrfs_member_id(identity.device_id(), &identity.device_uuid())?;
        try_push(&mut required, id)?;
    }
    Ok(FilesystemMemberDiscovery::new(
        DetectedBootSector::Btrfs,
        inspected,
        required,
    ))
}

fn timestamp_to_utc(timestamp: BtrfsTimestamp) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(timestamp.seconds(), timestamp.nanoseconds())
}

fn metadata_of(inode: &BtrfsInode, sector_size: u32) -> FsMetadata {
    let is_dir = inode.file_type().is_directory();
    FsMetadata {
        size: if is_dir { 0 } else { inode.size() },
        // The inode counts the exact length of inline data. Linux rounds it up.
        allocated: inode
            .allocated_bytes()
            .checked_next_multiple_of(u64::from(sector_size)),
        is_dir,
        is_symlink: inode.file_type().is_symbolic_link(),
        created: timestamp_to_utc(inode.created()),
        modified: timestamp_to_utc(inode.modified()),
        accessed: timestamp_to_utc(inode.accessed()),
        readonly: inode.mode() & 0o222 == 0,
        hidden: false,
        system: false,
    }
}

fn entry_flags(file_type: BtrfsFileType, inode: &BtrfsInode) -> FsEntryFlags {
    let mut flags = link_flags(file_type.is_symbolic_link());
    if inode.link_count() > 1 {
        flags.insert(FsEntryFlags::HARD_LINK);
    }
    flags
}

/// The Btrfs part of a [`BtrfsFilesystem`].
pub struct BtrfsFormat<R: ReadAt> {
    volume: Btrfs<R>,
    root: BtrfsEntry,
}

impl<R: ReadAt> fmt::Debug for BtrfsFormat<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BtrfsFormat")
            .field("volume", &self.volume)
            .finish_non_exhaustive()
    }
}

/// A raw Btrfs volume exposed through [`TargetFilesystem`].
pub type BtrfsFilesystem<R> = FormatFilesystem<BtrfsFormat<R>>;

impl<R: ReadAt> FormatFilesystem<BtrfsFormat<R>> {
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
        Self::from_volume(Btrfs::new(reader).at("/")?, root)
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
        Self::from_volume(Btrfs::from_devices(readers).at("/")?, root)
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
        Self::from_volume(Btrfs::from_device_sources(sources).at("/")?, root)
    }

    fn from_volume(volume: Btrfs<R>, root: &FilesystemRoot) -> FsResult<Self> {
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
                let components = posix_components(path)?;
                volume.subvolume_at_path(components.iter().map(|component| component.as_bytes()))
            }
            FilesystemRoot::Index(_) | FilesystemRoot::Name(_) | FilesystemRoot::Role(_) => {
                return Err(OpenError::UnsupportedRoot {
                    driver: NAME,
                    root: root.clone(),
                }
                .into());
            }
        }
        .at("/")?;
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
        Self::from_format(BtrfsFormat {
            volume,
            root: entry,
        })
    }

    /// Access the format parser.
    #[must_use]
    pub fn volume(&self) -> &Btrfs<R> {
        &self.format.volume
    }

    /// Root selected for this mounted view.
    #[must_use]
    pub fn selected_root(&self) -> BtrfsEntry {
        self.format.root
    }
}

impl<R: ReadAt> Format for BtrfsFormat<R> {
    type Node = BtrfsEntry;
    type Stream = BtrfsFile;
    type Error = BtrfsError;

    fn resolve(&self, path: &str) -> FsResult<BtrfsEntry> {
        let components = posix_components(path)?;
        let components = components.iter().map(|component| component.as_bytes());
        self.volume
            .resolve_path_from(self.root, components)
            .at(path)
    }

    fn kind(&self, node: &BtrfsEntry, path: &str) -> FsResult<NodeKind> {
        let file_type = self.volume.inode(*node).at(path)?.file_type();
        Ok(NodeKind::directory_or_file(file_type.is_directory()))
    }

    fn metadata(&self, node: &BtrfsEntry, path: &str) -> FsResult<FsMetadata> {
        let sector_size = self.volume.superblock().sector_size();
        Ok(metadata_of(
            &self.volume.inode(*node).at(path)?,
            sector_size,
        ))
    }

    fn list(&self, node: &BtrfsEntry, path: &str) -> FsResult<Vec<FsEntry>> {
        let sector_size = self.volume.superblock().sector_size();
        let raw = self.volume.read_dir(*node).at(path)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(raw.len())
            .map_err(OutOfMemory::from)?;
        for raw in raw {
            let entry = raw.entry();
            let inode = self.volume.inode(entry).at(path)?;
            entries.push(FsEntry {
                name: string_from_bytes(raw.into_name())?,
                flags: entry_flags(inode.file_type(), &inode),
                file_id: Some(entry.object_id()),
                metadata: metadata_of(&inode, sector_size),
            });
        }
        Ok(entries)
    }

    fn open_stream(&self, node: &BtrfsEntry, path: &str) -> FsResult<BtrfsFile> {
        self.volume.open_file(*node).at(path)
    }

    fn length(_node: &BtrfsEntry, stream: &BtrfsFile) -> u64 {
        stream.len()
    }

    fn read_at(
        &self,
        _node: &BtrfsEntry,
        stream: &BtrfsFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, BtrfsError> {
        stream.read_at(&self.volume, offset, buffer)
    }

    fn read_link(&self, node: &BtrfsEntry, path: &str) -> FsResult<Vec<u8>> {
        let inode = self.volume.inode(*node).at(path)?;
        let is_link = inode.file_type().is_symbolic_link();
        read_link_target(path, is_link, inode.size(), |offset, buffer| {
            self.volume.read_file_range(*node, offset, buffer)
        })
    }

    /// Reads the tree of each subvolume one time. The progress is the number of
    /// blocks, without a total.
    ///
    /// A snapshot has the names of the subvolumes below its source, but not
    /// their content. Such a directory is empty here, as on Linux. A file
    /// without a name is an orphan.
    fn tree(&self, progress: &mut dyn Progress) -> Option<FsResult<FsTree>> {
        Some(tree::read(&self.volume, self.root, progress))
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.volume.superblock().total_bytes())
    }

    /// Each subvolume has its own numbers.
    fn directory_places(&self) -> Option<usize> {
        None
    }

    fn free_space(&self) -> Option<u64> {
        Some(
            self.volume
                .superblock()
                .total_bytes()
                .saturating_sub(self.volume.superblock().bytes_used()),
        )
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(self.volume.superblock().fsid()).ok()
    }
}

/// Driver for read-only Btrfs volumes, including native multi-device layouts.
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsDriver;

impl FilesystemDriver for BtrfsDriver {
    fn name(&self) -> &'static str {
        NAME
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Btrfs
    }

    fn probe_devices(
        &self,
        devices: &DeviceSet,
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
        match probe_zoned_superblock(devices.primary(), &zoned) {
            Ok(true) => Ok(Some(DetectedBootSector::Btrfs)),
            Ok(false) | Err(BtrfsError::ZonedSuperblockNotFound) => Ok(None),
            Err(error) => Err(error.at("/")),
        }
    }

    fn discover_members(
        &self,
        member: &DeviceMember,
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
            match probe_zoned_superblock(member, zoned_device) {
                Ok(true) => {}
                Ok(false) | Err(BtrfsError::ZonedSuperblockNotFound) => return Ok(None),
                Err(error) => return Err(error.at("/")),
            }
        }
        inspect_btrfs_member(member, zoned).map(Some)
    }

    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        BtrfsFilesystem::new(reader)?.boxed()
    }

    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        BtrfsFilesystem::new_with_root(reader, options.root())?.boxed()
    }

    fn open_devices(
        &self,
        devices: DeviceSet,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        BtrfsFilesystem::from_device_sources(btrfs_device_sources(devices)?)?.boxed()
    }

    fn open_devices_with_options(
        &self,
        devices: DeviceSet,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_recovery(self.name(), options)?;
        let sources = btrfs_device_sources(devices)?;
        BtrfsFilesystem::from_device_sources_with_root(sources, options.root())?.boxed()
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;

    use fsmnt_parser_core::io::{self, Cursor};
    use fsmnt_testkit::{CountingReader, read_optional_fixture};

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
            Box::new(Cursor::new(vec![
                0_u8;
                usize::try_from(2 * zone_size)
                    .expect("test image size fits usize")
            ])),
            2 * zone_size,
            4096,
        )
        .expect("device member")
        .with_zone_reporter(Box::new(reporter))
    }

    #[test]
    fn invalid_superblock_is_reported_before_bootstrap() {
        let reader = Box::new(Cursor::new(vec![0_u8; 0x1_1000]));
        let Err(FsError::Format(error)) = BtrfsDriver.open(reader, DetectedBootSector::Btrfs)
        else {
            panic!("zeroed superblock must fail");
        };
        assert!(matches!(
            error.downcast_ref(),
            Some(BtrfsError::InvalidMagic { .. })
        ));
    }

    #[test]
    fn a_handle_reuses_the_extent_map() {
        let Some(image) = read_optional_fixture(
            env!("CARGO_MANIFEST_DIR"),
            "../formats/fs-btrfs/testdata/btrfs-basic.img",
        ) else {
            return;
        };
        let fs = BtrfsFilesystem::new(CountingReader::new(image)).expect("open the volume");
        let file = fs.open("hello.txt").expect("open").into_file();
        let file = file.expect("a file");
        fs.format.volume.reader().reset_stats();
        let mut content = [0_u8; 5];
        for (offset, expected) in [(0, b"hello"), (5, b" from")] {
            fs.read_open_file(&file, offset, &mut content)
                .expect("read");
            assert_eq!(&content, expected);
        }
        let stats = fs.format.volume.reader().stats();
        assert_eq!(stats.read_calls(), 0, "the handle has the inline extent");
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
        let devices = DeviceSet::new(empty_zoned_member());
        assert!(
            BtrfsDriver
                .probe_devices(&devices, DetectedBootSector::Unknown)
                .expect("probe empty zoned source")
                .is_none()
        );
    }
}
