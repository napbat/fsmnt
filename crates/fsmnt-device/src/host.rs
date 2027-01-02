//! The drives and the logical volumes of the host.
//!
//! `fsmnt-host` implements [`HostDriveEnumerator`] and [`HostVolumeResolver`]
//! for each system. A program uses them to find what it can open. The types
//! hold paths of the host, so the module needs the feature `std`.

use std::fmt;
use std::path::{Path, PathBuf};

use tracing::debug;

use crate::{
    BlockZoneReporter, HostDriveBusType, HostDriveId, HostDriveResult, LogicalVolumeId,
    PhysicalExtent, ReadAt,
};

/// Information about a physical drive on the host.
#[derive(Debug, Clone)]
pub struct HostDriveInfo {
    /// Platform-agnostic drive identifier.
    pub id: HostDriveId,
    /// Full path to the drive device (e.g. `\\.\PhysicalDrive0` or
    /// `/dev/sda`).
    pub path: PathBuf,
    /// Total size in bytes (`None` if not accessible).
    pub size_bytes: Option<u64>,
    /// Logical sector size in bytes (typically 512 or 4096).
    pub sector_size: Option<u32>,
    /// Device model (if available).
    pub model: Option<String>,
    /// Device serial number (if available).
    pub serial_number: Option<String>,
    /// Bus type (SATA, `NVMe`, USB, …).
    pub bus_type: Option<HostDriveBusType>,
    /// Whether the drive has removable media.
    pub removable: Option<bool>,
    /// Whether we have read access to this drive.
    pub accessible: bool,
    /// Error message if access was denied or failed.
    pub access_error: Option<String>,
}

impl HostDriveInfo {
    /// Create a new [`HostDriveInfo`] with required fields.
    #[must_use]
    pub fn new(id: HostDriveId, path: PathBuf) -> Self {
        Self {
            id,
            path,
            size_bytes: None,
            sector_size: None,
            model: None,
            serial_number: None,
            bus_type: None,
            removable: None,
            accessible: false,
            access_error: None,
        }
    }

    /// Mark the drive as accessible with the given size.
    #[must_use]
    pub fn with_access(mut self, size_bytes: u64) -> Self {
        self.size_bytes = Some(size_bytes);
        self.accessible = true;
        self
    }

    /// Mark the drive as inaccessible with an error message.
    #[must_use]
    pub fn with_error(mut self, error: &str) -> Self {
        self.accessible = false;
        self.access_error = Some(error.to_string());
        self
    }

    /// Set the device model.
    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Set the serial number.
    #[must_use]
    pub fn with_serial(mut self, serial: impl Into<String>) -> Self {
        self.serial_number = Some(serial.into());
        self
    }

    /// Set the bus type.
    #[must_use]
    pub fn with_bus_type(mut self, bus_type: HostDriveBusType) -> Self {
        self.bus_type = Some(bus_type);
        self
    }

    /// Set whether the drive has removable media.
    #[must_use]
    pub fn with_removable(mut self, removable: bool) -> Self {
        self.removable = Some(removable);
        self
    }

    /// Set the size (for inaccessible drives where the size is still known,
    /// e.g. from sysfs).
    #[must_use]
    pub fn with_size(mut self, size_bytes: u64) -> Self {
        self.size_bytes = Some(size_bytes);
        self
    }

    /// Set the logical sector size in bytes.
    #[must_use]
    pub fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = Some(sector_size);
        self
    }
}

/// Trait for platform-specific host drive enumeration.
///
/// Each platform crate implements this trait to provide drive enumeration
/// functionality specific to that operating system.
///
/// All open methods provide **read-only** access with platform-specific
/// flags to prevent kernel side-effects (e.g. automount on macOS).
pub trait HostDriveEnumerator {
    /// The reader type returned by [`open_drive`](Self::open_drive). It must read
    /// any bytes, also if the system only reads whole sectors. See
    /// [`SectorReader`](crate::SectorReader).
    type Reader: ReadAt + 'static;

    /// Enumerate all physical drives on the host.
    ///
    /// Returns info for all drives found, including those with access
    /// denied (with `accessible = false`).
    ///
    /// # Errors
    ///
    /// Returns an error if drive enumeration itself failed (individual
    /// inaccessible drives are not an error).
    fn enumerate_drives() -> HostDriveResult<Vec<HostDriveInfo>>;

    /// Get information about a specific drive by ID.
    ///
    /// Returns info even if access is denied (with `accessible = false`).
    ///
    /// # Errors
    ///
    /// Returns an error if the drive does not exist or could not be
    /// queried.
    fn get_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo>;

    /// Open a drive for **read-only** raw access.
    ///
    /// # Errors
    ///
    /// Returns an error if the drive does not exist or cannot be opened
    /// (e.g. insufficient privileges).
    fn open_drive(id: &HostDriveId) -> HostDriveResult<Self::Reader>;
}

/// An operating-system logical volume and its physical provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalVolume {
    id: LogicalVolumeId,
    device_path: PathBuf,
    backing_extents: Vec<PhysicalExtent>,
    mount_points: Vec<PathBuf>,
    length: Option<u64>,
    sector_size: Option<u32>,
}

impl LogicalVolume {
    /// Create a logical-volume descriptor.
    #[must_use]
    pub fn new(
        id: LogicalVolumeId,
        device_path: PathBuf,
        backing_extents: Vec<PhysicalExtent>,
    ) -> Self {
        Self {
            id,
            device_path,
            backing_extents,
            mount_points: Vec::new(),
            length: None,
            sector_size: None,
        }
    }

    /// Attach the paths at which the operating system mounted this volume.
    #[must_use]
    pub fn with_mount_points(mut self, mount_points: Vec<PathBuf>) -> Self {
        self.mount_points = mount_points;
        self
    }

    /// Attach the logical volume's readable length.
    #[must_use]
    pub const fn with_length(mut self, length: u64) -> Self {
        self.length = Some(length);
        self
    }

    /// Attach the logical volume's reported sector size.
    #[must_use]
    pub const fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = Some(sector_size);
        self
    }

    /// Stable platform identifier.
    #[must_use]
    pub const fn id(&self) -> &LogicalVolumeId {
        &self.id
    }

    /// Platform device path used to open the logical block view.
    #[must_use]
    pub fn device_path(&self) -> &Path {
        &self.device_path
    }

    /// Physical extents which contribute storage to this logical volume.
    #[must_use]
    pub fn backing_extents(&self) -> &[PhysicalExtent] {
        &self.backing_extents
    }

    /// Filesystem paths at which this logical volume is mounted.
    #[must_use]
    pub fn mount_points(&self) -> &[PathBuf] {
        &self.mount_points
    }

    /// Logical readable length when reported by the operating system.
    #[must_use]
    pub const fn length(&self) -> Option<u64> {
        self.length
    }

    /// Logical sector size reported by the operating system.
    #[must_use]
    pub const fn sector_size(&self) -> Option<u32> {
        self.sector_size
    }

    /// Whether this volume currently has at least one mount point.
    #[must_use]
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty()
    }

    /// Whether `extent` is one of this volume's physical backing ranges.
    #[must_use]
    pub fn is_backed_by(&self, extent: &PhysicalExtent) -> bool {
        self.backing_extents
            .iter()
            .any(|candidate| candidate.has_same_start(extent))
    }
}

/// Platform support for resolving physical extents into logical volumes.
pub trait HostVolumeResolver: HostDriveEnumerator {
    /// Reader type returned for operating-system logical block views. It must read
    /// any bytes, as [`Reader`](HostDriveEnumerator::Reader) does.
    type VolumeReader: ReadAt + 'static;

    /// Discover logical volumes backed by `extent`.
    ///
    /// A result can contain several volumes, for example APFS volumes in one
    /// container or Linux logical volumes stacked above one physical volume.
    ///
    /// # Errors
    ///
    /// Returns an error if platform volume discovery fails.
    fn logical_volumes(extent: &PhysicalExtent) -> HostDriveResult<Vec<LogicalVolume>>;

    /// Create an on-demand zone reporter whose coordinates are relative to
    /// `extent`.
    ///
    /// The default implementation reports an ordinary non-zoned source.
    ///
    /// # Errors
    ///
    /// Returns an error when zone geometry exists but cannot be queried.
    fn physical_zone_reporter(
        _extent: &PhysicalExtent,
    ) -> HostDriveResult<Option<Box<dyn BlockZoneReporter>>> {
        Ok(None)
    }

    /// Open the operating system's logical block view of `volume`.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume disappeared, is locked, or cannot be
    /// opened for read-only access.
    fn open_logical_volume(volume: &LogicalVolume) -> HostDriveResult<Self::VolumeReader>;

    /// Create an on-demand zone reporter for an operating-system logical
    /// volume.
    ///
    /// The default implementation reports an ordinary non-zoned source.
    ///
    /// # Errors
    ///
    /// Returns an error when zone geometry exists but cannot be queried.
    fn logical_zone_reporter(
        _volume: &LogicalVolume,
    ) -> HostDriveResult<Option<Box<dyn BlockZoneReporter>>> {
        Ok(None)
    }
}

/// Provenance of an opened filesystem source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceOrigin {
    /// An operating-system logical block view.
    Logical(LogicalVolume),
    /// One or more directly opened physical partition extents.
    Raw(Vec<PhysicalExtent>),
}

/// Failure to choose one logical volume from discovered candidates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VolumeSelectionError {
    /// No logical volume is backed by the selected physical extent.
    NoneAvailable {
        /// Physical extent for which discovery returned no candidates.
        extent: PhysicalExtent,
    },
    /// An explicit logical-volume identifier did not match a candidate.
    NotFound {
        /// Requested logical-volume identifier.
        requested: LogicalVolumeId,
        /// Physical extent being resolved.
        extent: PhysicalExtent,
    },
    /// Automatic selection found several equally suitable candidates.
    Ambiguous {
        /// Candidate identifiers requiring an explicit choice.
        candidates: Vec<LogicalVolumeId>,
    },
}

impl fmt::Display for VolumeSelectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoneAvailable { extent } => {
                write!(
                    formatter,
                    "no operating-system logical volume is backed by {extent:?}"
                )
            }
            Self::NotFound { requested, extent } => {
                write!(
                    formatter,
                    "logical volume {requested} is not backed by {extent:?}"
                )
            }
            Self::Ambiguous { candidates } => {
                formatter.write_str("physical extent has several logical volumes: ")?;
                for (index, candidate) in candidates.iter().enumerate() {
                    if index != 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{candidate}")?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for VolumeSelectionError {}

/// Choose a logical volume according to `selection`.
///
/// Automatic selection prefers a sole mounted candidate. If none is mounted,
/// it accepts a sole discovered candidate. It never silently chooses between
/// several candidates.
///
/// # Errors
///
/// Returns [`VolumeSelectionError`] when no candidate exists, an explicit ID
/// is absent, or automatic selection remains ambiguous.
pub fn select_logical_volume(
    extent: &PhysicalExtent,
    candidates: &[LogicalVolume],
    selection: Option<&LogicalVolumeId>,
) -> Result<LogicalVolume, VolumeSelectionError> {
    debug!(
        drive = %extent.drive(),
        offset = extent.offset(),
        candidates = candidates.len(),
        volumes = ?candidates.iter().map(|candidate| candidate.id().as_str()).collect::<Vec<_>>(),
        mount_points = ?candidates
            .iter()
            .flat_map(LogicalVolume::mount_points)
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>(),
        "enumerated the logical volumes backing the extent"
    );

    if let Some(requested) = selection {
        let selected = candidates
            .iter()
            .find(|candidate| candidate.id() == requested)
            .cloned()
            .ok_or_else(|| VolumeSelectionError::NotFound {
                requested: requested.clone(),
                extent: extent.clone(),
            })?;
        debug!(volume = %selected.id(), "selected the logical volume the caller named");
        return Ok(selected);
    }

    let mounted: Vec<&LogicalVolume> = candidates
        .iter()
        .filter(|candidate| candidate.is_mounted())
        .collect();
    if let [candidate] = mounted.as_slice() {
        debug!(volume = %candidate.id(), "selected the only mounted logical volume");
        return Ok((*candidate).clone());
    }
    if mounted.len() > 1 {
        return Err(VolumeSelectionError::Ambiguous {
            candidates: mounted
                .into_iter()
                .map(|candidate| candidate.id().clone())
                .collect(),
        });
    }

    match candidates {
        [] => Err(VolumeSelectionError::NoneAvailable {
            extent: extent.clone(),
        }),
        [candidate] => {
            debug!(volume = %candidate.id(), "selected the only logical volume backing the extent");
            Ok(candidate.clone())
        }
        many => Err(VolumeSelectionError::Ambiguous {
            candidates: many
                .iter()
                .map(|candidate| candidate.id().clone())
                .collect(),
        }),
    }
}

#[cfg(test)]
mod tests;
