//! Opening one filesystem from a drive or a disk image.

mod device;
mod fstab;
mod image;
mod truncation;

pub(crate) use device::locate_partitions;
pub use device::{
    OpenDeviceError, OpenedPartition, PartitionOpenOptions, open_device_at_offset,
    open_device_partition, open_device_partition_with_options,
};
pub use fstab::{
    FstabError, FstabMountError, open_device_partition_with_fstab, open_image_with_fstab,
};
pub use image::{
    ImageOpenOptions, OpenImageError, OpenedImage, open_image, open_image_with_options,
};
pub use truncation::missing_filesystem_bytes;
