//! Files that need no space for the parts that nobody wrote.

use std::fs::File;

/// Lets the parts of a new, empty file that nobody writes take no space.
///
/// The filesystems of Unix do this for each file, and NTFS only on request. A
/// filesystem without support, such as FAT, makes a normal file.
#[cfg(windows)]
#[expect(unsafe_code, reason = "std has no API for sparse files on Windows")]
pub(super) fn allow_holes(file: &File) {
    use std::os::windows::io::AsRawHandle as _;
    use std::ptr;

    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    let mut returned = 0;
    // SAFETY: The handle is open for the whole call. The request takes no input
    // and no output, so both buffers are null with length zero. The handle is
    // synchronous, so there is no `OVERLAPPED`, and `returned` is valid.
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    if result == 0 {
        let error = std::io::Error::last_os_error();
        tracing::debug!(%error, "the image needs its whole length on the disk");
    }
}

/// See the function for Windows.
#[cfg(not(windows))]
pub(super) fn allow_holes(_file: &File) {}
