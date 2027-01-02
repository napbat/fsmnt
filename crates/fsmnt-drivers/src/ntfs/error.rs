//! Why an NTFS volume does not open for changes.

use fs_ntfs::NtfsError;
use fsmnt_vfs::FsError;

use crate::adapter::FormatError;

/// Why an NTFS volume does not open for changes, and what the user must do.
///
/// It is the value of an [`FsError::Format`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NtfsOpenError {
    /// The last program did not close the volume.
    #[error(
        "the NTFS volume is dirty: the last program did not close it, or Windows found an error; \
         let Windows repair it with `chkdsk /f` first, or open it only for reads"
    )]
    Dirty(#[source] NtfsError),

    /// The log has changes that are not in their places.
    #[error(
        "the log of the NTFS volume has changes that are not on the volume; attach it to Windows, \
         which writes them, and then shut Windows down fully (`shutdown /s /t 0`), or open it \
         only for reads"
    )]
    LogNotClean(#[source] NtfsError),

    /// A Windows that sleeps uses the volume.
    #[error(
        "Windows sleeps and still uses this NTFS volume (hibernation or fast startup), so a \
         change would damage it; start that Windows and shut it down fully (`shutdown /s /t 0`), \
         or open the volume only for reads"
    )]
    Hibernated(#[source] NtfsError),

    /// The volume has a form that the writer does not know.
    #[error("the NTFS volume cannot change: {0}; open it only for reads")]
    Unsupported(#[source] NtfsError),
}

/// Converts an error of the open.
pub(super) fn open_error(error: NtfsError) -> FsError {
    FsError::format(match error {
        NtfsError::VolumeDirty => NtfsOpenError::Dirty(error),
        NtfsError::LogNotClean => NtfsOpenError::LogNotClean(error),
        NtfsError::Hibernated => NtfsOpenError::Hibernated(error),
        NtfsError::UnsupportedVersion { .. } | NtfsError::NotWritable { .. } => {
            NtfsOpenError::Unsupported(error)
        }
        error => return error.at("/"),
    })
}
