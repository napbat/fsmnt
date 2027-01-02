//! Questions to a device through `DeviceIoControl`.

use std::mem::offset_of;
use std::os::windows::io::AsRawHandle as _;

use fsmnt_hostfile::HostFile;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    FILE_ALIGNMENT_INFO, FileAlignmentInfo, GetFileInformationByHandleEx,
};
use windows::Win32::System::Ioctl::{
    DISK_GEOMETRY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY,
    IOCTL_DISK_GET_LENGTH_INFO,
};

use crate::common::RequestRules;

/// The largest sector of a common drive.
const LARGE_SECTOR: u32 = 4096;

/// Returns what Windows demands of a request to a raw disk or volume.
pub(crate) fn request_rules(device: &HostFile) -> RequestRules {
    // A request for large sectors is also right for a drive with small ones.
    let sector_size = sector_size(device)
        .filter(|size| size.is_power_of_two())
        .unwrap_or(LARGE_SECTOR);
    let strictest = sector_size as usize;
    let alignment = buffer_alignment(device)
        .filter(|alignment| alignment.is_power_of_two() && *alignment <= strictest)
        .unwrap_or(strictest);
    RequestRules {
        sector_size,
        alignment,
    }
}

/// Returns the number that the address of each buffer must be a multiple of.
#[expect(unsafe_code, reason = "std has no API for the alignment of a device")]
fn buffer_alignment(device: &HostFile) -> Option<usize> {
    let mut answer = FILE_ALIGNMENT_INFO::default();
    let size = u32::try_from(size_of_val(&answer)).ok()?;
    // SAFETY: The handle is open, and the function writes at most `size` bytes to
    // `answer`.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(device.file().as_raw_handle()),
            FileAlignmentInfo,
            (&raw mut answer).cast(),
            size,
        )
    }
    .ok()?;
    // The answer is a mask of the address bits that must be zero.
    usize::try_from(answer.AlignmentRequirement)
        .ok()?
        .checked_add(1)
}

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
