//! Questions to a device through `DeviceIoControl`.

use std::mem::offset_of;

use fsmnt_hostfile::HostFile;
use windows::Win32::System::Ioctl::{
    DISK_GEOMETRY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY,
    IOCTL_DISK_GET_LENGTH_INFO,
};

/// Sends a request that only reads, and returns the part of `output` that the
/// device filled. `None` stands for a device that does not answer.
///
/// The buffers are bytes, because an answer has a variable length and no
/// alignment.
#[expect(unsafe_code, reason = "`control` cannot check what the request does")]
pub(super) fn query<'a>(
    device: &HostFile,
    request: u32,
    input: &[u8],
    output: &'a mut [u8],
) -> Option<&'a [u8]> {
    // SAFETY: Each request of this crate has `METHOD_BUFFERED`, and its structures
    // hold no pointers.
    let returned = unsafe { device.control(request, input, output) }.ok()?;
    output.get(..returned)
}

/// Returns the length of a disk or a volume in bytes.
pub(crate) fn length(device: &HostFile) -> Option<u64> {
    let mut output = [0; size_of::<GET_LENGTH_INFORMATION>()];
    let answer = query(device, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut output)?;
    let length = read_i64_le(answer, offset_of!(GET_LENGTH_INFORMATION, Length))?;
    u64::try_from(length).ok()
}

/// Returns the logical sector size of a disk or a volume in bytes.
pub(super) fn sector_size(device: &HostFile) -> Option<u32> {
    let mut output = [0; size_of::<DISK_GEOMETRY>()];
    let answer = query(device, IOCTL_DISK_GET_DRIVE_GEOMETRY, &[], &mut output)?;
    read_u32_le(answer, offset_of!(DISK_GEOMETRY, BytesPerSector)).filter(|size| *size > 0)
}

/// Read a little-endian `u32` from `buffer` at `offset`.
pub(super) fn read_u32_le(buffer: &[u8], offset: usize) -> Option<u32> {
    let bytes = buffer.get(offset..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

/// Read a little-endian `i64` from `buffer` at `offset`.
pub(super) fn read_i64_le(buffer: &[u8], offset: usize) -> Option<i64> {
    let bytes = buffer.get(offset..)?.first_chunk()?;
    Some(i64::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::{read_i64_le, read_u32_le};

    #[test]
    fn a_field_must_fit_in_the_answer() {
        let buf = [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0x80];
        assert_eq!(read_u32_le(&buf, 0), Some(0x1234_5678));
        assert_eq!(read_i64_le(&buf, 4), Some(i64::MIN));
        assert_eq!(read_u32_le(&buf, 9), None);
        assert_eq!(read_i64_le(&buf, 5), None);
        assert_eq!(read_u32_le(&buf, 13), None);
    }
}
