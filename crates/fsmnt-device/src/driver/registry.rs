//! The set of drivers that a program knows.

use std::fmt;

use fsmnt_core::{FsError, FsResult, TargetFilesystem};
use tracing::debug;

use super::{
    DeviceReader, DeviceWriter, FilesystemDriver, FilesystemOpenOptions, ResolvedFilesystem,
    ResolvedMemberDiscovery,
};
use crate::{DetectedBootSector, DeviceMember, DeviceSet};

/// An ordered collection of [`FilesystemDriver`]s.
///
/// Drivers are consulted in registration order; the first driver that
/// [`supports`](FilesystemDriver::supports) a detected type wins.
#[derive(Default)]
pub struct DriverRegistry {
    drivers: Vec<Box<dyn FilesystemDriver>>,
}

impl fmt::Debug for DriverRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriverRegistry")
            .field("drivers", &self.drivers.len())
            .finish_non_exhaustive()
    }
}

impl DriverRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a driver.  Drivers are tried in registration order.
    pub fn register(&mut self, driver: Box<dyn FilesystemDriver>) {
        self.drivers.push(driver);
    }

    /// Returns `true` if no drivers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.drivers.is_empty()
    }

    /// The names of all registered drivers, in registration order.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.drivers.iter().map(|d| d.name()).collect()
    }

    /// Find the first registered driver that supports `detected`.
    #[must_use]
    pub fn find(&self, detected: DetectedBootSector) -> Option<&dyn FilesystemDriver> {
        self.drivers
            .iter()
            .find(|d| d.supports(detected))
            .map(AsRef::as_ref)
    }

    /// Open a filesystem over `reader` using the first driver that
    /// supports `detected`.
    ///
    /// # Errors
    ///
    /// Returns an error if no registered driver supports `detected`, or if
    /// the selected driver fails to open the partition.
    pub fn open(
        &self,
        reader: Box<dyn DeviceReader>,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.require(detected)?.open(reader, detected)
    }

    /// Open a filesystem using explicit filesystem-owned root options.
    ///
    /// # Errors
    ///
    /// Returns an error if no driver supports `detected`, the selected driver
    /// rejects the requested root, or opening fails.
    pub fn open_with_options(
        &self,
        reader: Box<dyn DeviceReader>,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.require(detected)?
            .open_with_options(reader, detected, options)
    }

    /// Open a filesystem whose source can change.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the driver only reads. Also returns
    /// an error if no driver supports `detected` or if opening fails.
    pub fn open_writable(
        &self,
        device: Box<dyn DeviceWriter>,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.require(detected)?
            .open_writable(device, detected, options)
    }

    /// Open a filesystem over one or more raw device members.
    ///
    /// # Errors
    ///
    /// Returns an error if no registered driver supports `detected`, if the
    /// selected driver rejects the supplied device set, or if parsing fails.
    #[tracing::instrument(skip_all, fields(members = devices.len(), detected = ?detected))]
    pub fn open_devices(
        &self,
        mut devices: DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let Some((driver, resolved)) = self.find_for_devices(&mut devices, detected)? else {
            return Err(self.no_driver_error(detected));
        };
        driver.open_devices(devices, resolved)
    }

    /// Open one or more raw members using filesystem-owned root options.
    ///
    /// # Errors
    ///
    /// Returns an error if no driver supports `detected`, the selected driver
    /// rejects the requested root or device set, or opening fails.
    pub fn open_devices_with_options(
        &self,
        devices: DeviceSet,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.open_devices_with_options_resolved(devices, detected, options)
            .map(|opened| opened.filesystem)
    }

    /// Open device members and preserve the format selected by a
    /// geometry-dependent driver probe.
    ///
    /// # Errors
    ///
    /// Returns an error if probing fails, no driver recognizes the source, or
    /// the selected driver cannot open the requested filesystem root.
    #[tracing::instrument(skip_all, fields(members = devices.len(), detected = ?detected))]
    pub fn open_devices_with_options_resolved(
        &self,
        mut devices: DeviceSet,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<ResolvedFilesystem> {
        let Some((driver, resolved)) = self.find_for_devices(&mut devices, detected)? else {
            return Err(self.no_driver_error(detected));
        };
        let filesystem = driver.open_devices_with_options(devices, resolved, options)?;
        Ok(ResolvedFilesystem {
            filesystem,
            detected: resolved,
        })
    }

    /// Ask registered drivers for filesystem-owned member identities.
    ///
    /// Drivers are consulted in registration order. A driver must return
    /// `None` without error when the member is not its format.
    ///
    /// # Errors
    ///
    /// Returns an error when a driver positively identifies the member but
    /// cannot parse its authoritative discovery metadata.
    pub fn discover_members(
        &self,
        member: &mut DeviceMember,
        detected: DetectedBootSector,
    ) -> FsResult<Option<ResolvedMemberDiscovery>> {
        for driver in &self.drivers {
            if let Some(discovery) = driver.discover_members(member, detected)? {
                debug!(
                    driver = driver.name(),
                    detected = ?discovery.detected(),
                    required = discovery.required_members().len(),
                    "driver identified the members of a multi-device filesystem"
                );
                return Ok(Some(ResolvedMemberDiscovery {
                    driver_name: driver.name(),
                    discovery,
                }));
            }
        }
        Ok(None)
    }

    fn find_for_devices<'a>(
        &'a self,
        devices: &mut DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Option<(&'a dyn FilesystemDriver, DetectedBootSector)>> {
        for driver in &self.drivers {
            if let Some(resolved) = driver.probe_devices(devices, detected)? {
                debug!(
                    driver = driver.name(),
                    detected = ?detected,
                    resolved = ?resolved,
                    "driver claimed the device set"
                );
                return Ok(Some((driver.as_ref(), resolved)));
            }
        }
        Ok(None)
    }

    /// The driver for `detected`, or the error that names the known drivers.
    fn require(&self, detected: DetectedBootSector) -> FsResult<&dyn FilesystemDriver> {
        self.find(detected)
            .ok_or_else(|| self.no_driver_error(detected))
    }

    fn no_driver_error(&self, detected: DetectedBootSector) -> FsError {
        let available = if self.drivers.is_empty() {
            "none registered".to_string()
        } else {
            self.names().join(", ")
        };
        FsError::Filesystem(format!(
            "no filesystem driver for {detected:?} (available drivers: {available})"
        ))
    }
}
