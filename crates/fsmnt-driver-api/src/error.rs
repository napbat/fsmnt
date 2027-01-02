//! Why no driver can open a source in the way that the caller asks for.

use alloc::vec::Vec;
use core::fmt;

use fsmnt_device::DetectedBootSector;
use fsmnt_vfs::FsError;

use crate::FilesystemRoot;

/// A request that a driver, or each driver of a registry, cannot honour.
///
/// It is the value of an [`FsError::Format`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum OpenError {
    /// No driver of the registry knows the format.
    #[error(
        "no filesystem driver for {detected:?} (available drivers: {})",
        Names(available)
    )]
    NoDriver {
        /// The format of the source.
        detected: DetectedBootSector,
        /// The names of the drivers that the registry has.
        available: Vec<&'static str>,
    },

    /// The format does not have a root of this kind.
    #[error("filesystem driver {driver:?} does not support root selector {root:?}")]
    UnsupportedRoot {
        /// The name of the driver.
        driver: &'static str,
        /// The root that the caller asked for.
        root: FilesystemRoot,
    },

    /// The format has no backup superblocks.
    #[error(
        "filesystem driver {driver:?} cannot open from the backup metadata in block group \
         {group}; backup superblocks are an ext2/3/4 feature"
    )]
    UnsupportedBackup {
        /// The name of the driver.
        driver: &'static str,
        /// The block group that the caller asked for.
        group: u32,
    },

    /// The driver has no salvage mode.
    #[error(
        "filesystem driver {driver:?} has no salvage mode; --salvage recovers files from ext \
         volumes whose directory tree is damaged"
    )]
    UnsupportedSalvage {
        /// The name of the driver.
        driver: &'static str,
    },

    /// The driver writes a format that no system of the vendor has checked, and the options
    /// do not accept that.
    #[error(
        "filesystem driver {driver:?} can change this volume, but no system of its vendor has \
         checked the result; keep a copy, and accept that with --unproven-writes"
    )]
    UnprovenWrites {
        /// The name of the driver.
        driver: &'static str,
    },

    /// The driver cannot repair a volume.
    #[error("filesystem driver {driver:?} cannot repair a volume before it changes it")]
    UnsupportedRepair {
        /// The name of the driver.
        driver: &'static str,
    },
}

impl From<OpenError> for FsError {
    fn from(error: OpenError) -> Self {
        Self::format(error)
    }
}

/// Writes a list of names for a message.
struct Names<'a>(&'a [&'static str]);

impl fmt::Display for Names<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((first, rest)) = self.0.split_first() else {
            return f.write_str("none registered");
        };
        f.write_str(first)?;
        rest.iter().try_for_each(|name| write!(f, ", {name}"))
    }
}
