//! Linux: sysfs and the block devices.

mod drives;
mod sysfs;
mod volumes;
mod zones;

/// Returns the length of a block device in bytes.
pub(crate) fn device_length(device: &fsmnt_hostfile::HostFile) -> Option<u64> {
    std::io::Seek::seek(&mut device.file(), std::io::SeekFrom::End(0)).ok()
}
