//! Volumes that a volume manager puts together from several disks.

use std::io;
use std::sync::Arc;

use fsmnt_device::{
    AssembledVolume, BlockMap, DeviceMember, DiskReader, Mapping, Place, ReadAt, Segment,
    SourceMemberId,
};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_drivers::{SourceKind, UnreadableVolume, VolumeManager, VolumeSource, find_volumes};
use tracing::warn;

use super::{Disk, DiskError, Partition, SelectVolumeError, Volume};
use crate::layout::media::{MediaEntries, media_layout};
use crate::layout::{LayoutKind, LayoutPartition};

/// A volume can be on other volumes, such as LVM on a RAID. No real system has
/// more layers than this.
const MAX_LAYERS: usize = 4;

/// A volume of LVM, of Linux software RAID, of Windows dynamic disks or of Windows
/// Storage Spaces. It can be on several drives and images.
///
/// A volume can have a partition table, as a disk does. A virtual disk of Storage Spaces
/// usually has one. Each of its partitions is a `ManagedVolume` too, with the name and the
/// identifier of its volume, `/`, and the number of the partition: `pool/data/0`.
///
/// It works without the volume manager of the system, so it also reads the
/// disks of another computer. If a disk of a RAID is missing, the bytes come
/// from the other ones.
///
/// ```rust,no_run
/// use fsmnt::{Disk, ManagedVolume};
///
/// let disks = [Disk::image("first.E01"), Disk::image("second.E01")];
/// for volume in ManagedVolume::find(&disks)?.volumes {
///     println!("{} {}", volume.manager(), volume.name());
///     let hosts = volume.open()?.read("etc/hosts")?;
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct ManagedVolume {
    manager: VolumeManager,
    id: String,
    name: String,
    map: BlockMap,
    sector_size: u32,
    holds_volumes: bool,
    is_degraded: bool,
    /// The sources that the map counts.
    sources: Arc<[Source]>,
    drivers: Arc<DriverRegistry>,
}

/// The result of [`ManagedVolume::find`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ManagedVolumes {
    /// The volumes. A disk of one can be missing.
    pub volumes: Vec<ManagedVolume>,
    /// The volumes that exist, but that cannot be read, with the reason.
    pub unreadable: Vec<UnreadableVolume>,
}

impl ManagedVolumes {
    /// Returns the volume with this name or this identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no such volume, if more than one has the name, or if it
    /// is in [`unreadable`](Self::unreadable). If no volume has the name, the error has the
    /// names of all.
    pub fn by_name(&self, name: &str) -> Result<&ManagedVolume, SelectVolumeError> {
        let matches = || {
            let volumes = self.volumes.iter();
            volumes.filter(|volume| volume.name == name || volume.id == name)
        };
        let mut first = matches();
        match (first.next(), first.next()) {
            (Some(volume), None) => Ok(volume),
            (Some(_), Some(_)) => Err(SelectVolumeError::Ambiguous {
                name: name.to_owned(),
                ids: matches().map(|volume| volume.id.clone()).collect(),
            }),
            (None, _) => Err(self.missing(name)),
        }
    }

    fn missing(&self, name: &str) -> SelectVolumeError {
        let name = name.to_owned();
        if let Some(volume) = self.unreadable.iter().find(|volume| volume.name == name) {
            let reason = volume.reason.clone();
            return SelectVolumeError::Unreadable { name, reason };
        }
        let known = self.volumes.iter().map(|volume| {
            let has_name = !volume.name.is_empty();
            if has_name { &volume.name } else { &volume.id }.clone()
        });
        let known = known.collect();
        SelectVolumeError::NotFound { name, known }
    }
}

/// Bytes that can be a part of a volume.
#[derive(Clone, Debug)]
enum Source {
    Disk(Disk),
    Partition(Partition),
    Volume(ManagedVolume),
}

impl Source {
    fn member(&self) -> Result<DeviceMember, DiskError> {
        match self {
            Self::Disk(disk) => disk.member(),
            Self::Partition(partition) => partition.member(),
            Self::Volume(volume) => volume.member(),
        }
    }
}

impl ManagedVolume {
    /// Finds the volumes on `disks`. Give it all disks that can belong together.
    ///
    /// A volume on another volume, such as LVM on a RAID or a partition of a virtual disk,
    /// is in the list too. It comes after the other one.
    ///
    /// # Errors
    ///
    /// Returns an error if a disk cannot be read.
    pub fn find(disks: &[Disk]) -> Result<ManagedVolumes, DiskError> {
        let drivers = disks
            .first()
            .map_or_else(|| Disk::image("").registry(), Disk::registry);
        let mut sources = Vec::new();
        for disk in disks {
            let partitions = disk.partitions()?;
            let has_table = partitions
                .iter()
                .any(|partition| partition.layout().ordinal.is_some());
            let kind = if has_table {
                SourceKind::PartitionedDisk
            } else {
                SourceKind::Plain
            };
            sources.push((Source::Disk(disk.clone()), kind));
            if has_table {
                sources.extend(
                    partitions
                        .into_iter()
                        .map(|partition| (Source::Partition(partition), SourceKind::Plain)),
                );
            }
        }

        let mut found = ManagedVolumes::default();
        for _ in 0..MAX_LAYERS {
            if sources.is_empty() {
                break;
            }
            let layer = Self::find_layer(sources, &drivers, &mut found.unreadable)?;
            for holder in layer.iter().flat_map(Self::used_sources) {
                let Source::Volume(holder) = holder else {
                    continue;
                };
                for volume in &mut found.volumes {
                    volume.holds_volumes |= volume.id == holder.id;
                }
            }
            sources = Vec::new();
            for mut volume in layer {
                let partitions = volume.partitions().unwrap_or_else(|error| {
                    // A volume with too many missing disks is in the list without them.
                    if !matches!(error, DiskError::Assembly(_)) {
                        warn!(name = volume.name, %error, "cannot read the partition table of a volume");
                    }
                    Vec::new()
                });
                volume.holds_volumes = !partitions.is_empty();
                let kind = if volume.holds_volumes {
                    SourceKind::PartitionedDisk
                } else {
                    SourceKind::Plain
                };
                sources.push((Source::Volume(volume.clone()), kind));
                found.volumes.push(volume);
                for partition in partitions {
                    sources.push((Source::Volume(partition.clone()), SourceKind::Plain));
                    found.volumes.push(partition);
                }
            }
        }
        Ok(found)
    }

    /// Finds the volumes that are directly on `sources`.
    fn find_layer(
        sources: Vec<(Source, SourceKind)>,
        drivers: &Arc<DriverRegistry>,
        unreadable: &mut Vec<UnreadableVolume>,
    ) -> Result<Vec<Self>, DiskError> {
        let mut members = Vec::with_capacity(sources.len());
        let mut kept = Vec::with_capacity(sources.len());
        for (source, kind) in sources {
            match source.member() {
                Ok(member) => {
                    members.push((member, kind));
                    kept.push(source);
                }
                // A volume with too many missing disks cannot hold another one.
                Err(DiskError::Assembly(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let readers: Vec<_> = members
            .iter()
            .map(|(member, kind)| VolumeSource {
                length: member.length(),
                sector_size: member.sector_size(),
                kind: *kind,
                reader: member.reader(),
            })
            .collect();
        let found = find_volumes(&readers).map_err(io::Error::from)?;
        unreadable.extend(found.unreadable);
        let sources: Arc<[Source]> = kept.into();
        Ok(found
            .volumes
            .into_iter()
            .map(|found| {
                let mut volume = Self {
                    manager: found.manager,
                    id: found.volume.id,
                    name: found.volume.name,
                    map: found.volume.map,
                    sector_size: found.sector_size,
                    holds_volumes: false,
                    is_degraded: false,
                    sources: Arc::clone(&sources),
                    drivers: Arc::clone(drivers),
                };
                volume.is_degraded = volume.misses_a_disk();
                volume
            })
            .collect())
    }

    /// Returns the partitions, as [`find`](Self::find) does. A volume without a partition
    /// table has none.
    ///
    /// # Errors
    ///
    /// Returns an error if the partition table cannot be read, or if so many disks are
    /// missing that a part of the volume is lost.
    pub fn partitions(&self) -> Result<Vec<Self>, DiskError> {
        let disk = DiskReader::with_sector_size(self.assemble()?, self.sector_size)?;
        let MediaEntries {
            kind, partitions, ..
        } = media_layout(&disk, Some(self.size_bytes()));
        if !matches!(kind, LayoutKind::Gpt | LayoutKind::Mbr) {
            return Ok(Vec::new());
        }
        let sources: Arc<[Source]> = Arc::new([Source::Volume(self.clone())]);
        partitions
            .iter()
            .filter(|partition| !partition.is_beyond_end())
            .filter_map(|partition| Some((partition.ordinal?, partition)))
            .map(|(number, partition)| self.partition(number, partition, &sources))
            .collect()
    }

    fn partition(
        &self,
        number: usize,
        partition: &LayoutPartition,
        sources: &Arc<[Source]>,
    ) -> Result<Self, DiskError> {
        let place = Place {
            member: 0,
            offset: partition.offset,
        };
        let segment = Segment {
            start: 0,
            length: partition.available_bytes(),
            mapping: Mapping::Linear(Some(place)),
        };
        let name = if self.name.is_empty() {
            String::new()
        } else {
            format!("{}/{number}", self.name)
        };
        Ok(Self {
            id: format!("{}/{number}", self.id),
            name,
            map: BlockMap::new(vec![segment]).map_err(io::Error::other)?,
            holds_volumes: false,
            sources: Arc::clone(sources),
            drivers: Arc::clone(&self.drivers),
            ..*self
        })
    }

    fn misses_a_disk(&self) -> bool {
        let segments = self.map.segments().iter();
        let mut places = segments.flat_map(|segment| segment.mapping.columns());
        places.any(Option::is_none)
            || self
                .used_sources()
                .any(|source| matches!(source, Source::Volume(volume) if volume.is_degraded))
    }

    /// Returns the volume manager.
    #[must_use]
    pub const fn manager(&self) -> VolumeManager {
        self.manager
    }

    /// Returns the identifier. It stays the same on another computer.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the name, such as `group/root`, or `pool/data/0` for a partition. It can be
    /// empty.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.map.length()
    }

    /// The sources that hold a part of the volume.
    fn used_sources(&self) -> impl Iterator<Item = &Source> {
        self.map
            .segments()
            .iter()
            .flat_map(|segment| segment.mapping.columns().iter().flatten())
            .map(|place| &self.sources[place.member])
    }

    /// Returns whether the volume holds other volumes, such as a RAID with LVM
    /// on it, or a virtual disk with partitions. It then has no filesystem of its own.
    #[must_use]
    pub const fn holds_volumes(&self) -> bool {
        self.holds_volumes
    }

    /// Returns whether a disk of the volume, or of the volume below it, is missing or has
    /// old data. Another disk can have the same bytes, so [`open`](Self::open) can still
    /// work.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        self.is_degraded
    }

    /// Opens the bytes of the volume for reading.
    ///
    /// # Errors
    ///
    /// Returns an error if a disk cannot be read, or if so many disks are
    /// missing that a part of the volume is lost.
    pub fn reader(&self) -> Result<Box<dyn ReadAt>, DiskError> {
        Ok(Box::new(self.assemble()?))
    }

    /// Opens the filesystem.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes cannot be read, or if no driver can open
    /// the filesystem.
    pub fn open(&self) -> Result<Volume, DiskError> {
        self.open_with_options(&FilesystemOpenOptions::new())
    }

    /// Opens the filesystem with options for its driver.
    ///
    /// # Errors
    ///
    /// Returns an error as [`open`](Self::open) does, and if the driver does not
    /// have an option.
    pub fn open_with_options(&self, options: &FilesystemOpenOptions) -> Result<Volume, DiskError> {
        Volume::from_reader_with_options(self.assemble()?, &self.drivers, options)
    }

    fn assemble(&self) -> Result<AssembledVolume, DiskError> {
        let mut members: Vec<Option<DeviceMember>> = self.sources.iter().map(|_| None).collect();
        for segment in self.map.segments() {
            for place in segment.mapping.columns().iter().flatten() {
                if let Some(member @ None) = members.get_mut(place.member) {
                    *member = Some(self.sources[place.member].member()?);
                }
            }
        }
        Ok(AssembledVolume::new(self.map.clone(), members)?)
    }

    fn member(&self) -> Result<DeviceMember, DiskError> {
        let volume = self.assemble()?;
        let length = volume.length();
        Ok(DeviceMember::new(
            SourceMemberId::Synthetic(self.id.clone()),
            Box::new(volume),
            length,
            self.sector_size,
        )?)
    }
}
