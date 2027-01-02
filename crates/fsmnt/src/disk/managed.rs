//! Volumes that a volume manager puts together from several disks.

use std::io;
use std::sync::Arc;

use fsmnt_device::{AssembledVolume, BlockMap, DeviceMember, ReadAt, SourceMemberId};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_drivers::{SourceKind, UnreadableVolume, VolumeManager, VolumeSource, find_volumes};

use super::{Disk, DiskError, Partition, Volume};

/// A volume can be on other volumes, such as LVM on a RAID. No real system has
/// more layers than this.
const MAX_LAYERS: usize = 4;

/// A volume of LVM, of Linux software RAID or of Windows dynamic disks. It can
/// be on several drives and images.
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
    holds_volumes: bool,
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
    /// A volume on another volume, such as LVM on a RAID, is in the list too.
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
            sources = layer
                .iter()
                .map(|volume| (Source::Volume(volume.clone()), SourceKind::Plain))
                .collect();
            for holder in layer.iter().flat_map(Self::used_sources) {
                let Source::Volume(holder) = holder else {
                    continue;
                };
                for volume in &mut found.volumes {
                    volume.holds_volumes |= volume.id == holder.id;
                }
            }
            found.volumes.extend(layer);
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
            .map(|found| Self {
                manager: found.manager,
                id: found.volume.id,
                name: found.volume.name,
                map: found.volume.map,
                holds_volumes: false,
                sources: Arc::clone(&sources),
                drivers: Arc::clone(drivers),
            })
            .collect())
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

    /// Returns the name, such as `group/root`. It can be empty.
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
    /// on it. It then has no filesystem of its own.
    #[must_use]
    pub const fn holds_volumes(&self) -> bool {
        self.holds_volumes
    }

    /// Returns whether a disk of the volume is missing. Another disk can have
    /// the same bytes, so [`open`](Self::open) can still work.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.map
            .segments()
            .iter()
            .any(|segment| segment.mapping.columns().contains(&None))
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
        let (length, sector_size) = (volume.length(), volume.sector_size());
        Ok(DeviceMember::new(
            SourceMemberId::Synthetic(self.id.clone()),
            Box::new(volume),
            length,
            sector_size,
        )?)
    }
}
