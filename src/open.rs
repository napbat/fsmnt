//! Opening one filesystem from a drive or a disk image.

mod device;
mod image;
mod truncation;

pub(crate) use device::locate_partitions;
pub use device::{
    OpenedPartition, PartitionOpenOptions, open_device_at_offset, open_device_partition,
    open_device_partition_with_options, open_device_partition_with_selection,
};
pub use image::{
    ImageOpenOptions, OpenImageError, OpenedImage, open_image, open_image_with_options,
};
pub use truncation::missing_filesystem_bytes;
