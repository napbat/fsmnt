//! Linux: sysfs and the block devices.

mod drives;
mod sysfs;
mod volumes;
mod zones;

/// The kernel reads any bytes of a block device through its cache.
pub(crate) fn request_rules(_device: &fsmnt_hostfile::HostFile) -> crate::common::RequestRules {
    crate::common::RequestRules {
        sector_size: 1,
        alignment: 1,
    }
}

/// Returns the length of a block device in bytes.
pub(crate) fn device_length(device: &fsmnt_hostfile::HostFile) -> Option<u64> {
    std::io::Seek::seek(&mut device.file(), std::io::SeekFrom::End(0)).ok()
}
