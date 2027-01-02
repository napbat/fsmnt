//! Windows: the physical drives and the volumes of the mount manager.

mod drives;
mod ioctl;
mod volumes;

pub(crate) use ioctl::length as device_length;
pub use volumes::{VolumeInfo, enumerate_volumes, find_volumes_for_extent};
