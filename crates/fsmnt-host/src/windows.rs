//! Windows: the physical drives and the volumes of the mount manager.

mod drives;
mod volumes;

pub use drives::HostDrives;
pub use volumes::{VolumeInfo, enumerate_volumes, find_volumes_for_extent};
