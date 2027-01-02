//! Files that need no space for the parts that nobody wrote.

use fsmnt_hostfile::HostFile;

/// Lets the parts of a new, empty file that nobody writes take no space.
///
/// The filesystems of Unix do this for each file, and NTFS only on request. A
/// filesystem without support, such as FAT, makes a normal file.
#[cfg(windows)]
#[expect(unsafe_code, reason = "std has no API for sparse files on Windows")]
pub(super) fn allow_holes(file: &HostFile) {
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    // SAFETY: The request takes no input and gives no output.
    if let Err(error) = unsafe { file.control(FSCTL_SET_SPARSE, &[], &mut []) } {
        tracing::debug!(%error, "the image needs its whole length on the disk");
    }
}

/// See the function for Windows.
#[cfg(not(windows))]
pub(super) fn allow_holes(_file: &HostFile) {}
