//! The drives and volumes of the computer that runs the program.
//!
//! [`HostDrives`] lists the drives, opens them for reading, and finds the
//! volumes that the system shows for a partition. If the system denies the
//! access, it asks `fsmnt-proxy-server`. Each system has its own module:
//!
//! | System | Drives | Volumes |
//! |---|---|---|
//! | Linux | `/sys/block` | `holders` and `slaves` in sysfs (device-mapper, md) |
//! | macOS | `ioctl` and `IOKit` | the media graph of `IOKit`, with the APFS volumes |
//! | Windows | `PhysicalDrive` | the extents of each volume, also over several disks |
//!
//! On another system, the crate is empty.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use common::{HostDevice, HostDrives};
#[cfg(windows)]
pub use windows::{VolumeInfo, enumerate_volumes, find_volumes_for_extent};
