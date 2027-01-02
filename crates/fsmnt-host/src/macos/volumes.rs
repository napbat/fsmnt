//! macOS logical-volume discovery through the `IOKit` media graph.

use std::ffi::CStr;
use std::path::PathBuf;

use fsmnt_device::{
    HostDriveResult, HostVolumeResolver, LogicalVolume, LogicalVolumeId, PhysicalExtent,
};
use tracing::debug;

use crate::macos::drives::{HostDrives, open_device};
use crate::macos::iokit;

impl HostVolumeResolver for HostDrives {
    type VolumeReader = std::fs::File;

    fn logical_volumes(extent: &PhysicalExtent) -> HostDriveResult<Vec<LogicalVolume>> {
        let volumes: Vec<LogicalVolume> = iokit::logical_media_for_extent(extent)
            .into_iter()
            .map(|media| {
                let device_path = preferred_device_path(&media.bsd_name);
                let mut volume = LogicalVolume::new(
                    LogicalVolumeId::new(media.id),
                    device_path,
                    vec![extent.clone()],
                )
                .with_mount_points(mount_points_for(&media.bsd_name))
                .with_length(media.length);
                if let Some(sector_size) = media.sector_size {
                    volume = volume.with_sector_size(sector_size);
                }
                volume
            })
            .collect();

        debug!(
            drive = %extent.drive(),
            offset = extent.offset(),
            count = volumes.len(),
            "logical-volume candidates for extent"
        );
        for volume in &volumes {
            debug!(
                volume = %volume.id(),
                mount_points = ?volume.mount_points(),
                "logical-volume candidate"
            );
        }

        Ok(volumes)
    }

    fn open_logical_volume(volume: &LogicalVolume) -> HostDriveResult<Self::VolumeReader> {
        open_device(&volume.device_path().to_string_lossy())
    }
}

fn preferred_device_path(bsd_name: &str) -> PathBuf {
    let raw = PathBuf::from(format!("/dev/r{bsd_name}"));
    if raw.exists() {
        raw
    } else {
        PathBuf::from("/dev").join(bsd_name)
    }
}

fn mount_points_for(bsd_name: &str) -> Vec<PathBuf> {
    let expected_source = format!("/dev/{bsd_name}");
    mounted_filesystems()
        .into_iter()
        .filter_map(|mount| (mount.source == expected_source).then(|| PathBuf::from(mount.target)))
        .collect()
}

/// Extra records for filesystems that appear between the two `getfsstat`
/// calls.
const SPARE_MOUNT_ENTRIES: usize = 8;

struct MountedFilesystem {
    source: String,
    target: String,
}

/// List the mounted filesystems.
///
/// This uses `getfsstat` with a buffer that this function owns. The simpler
/// `getmntinfo` returns a static buffer that a call on another thread can
/// free.
#[expect(
    unsafe_code,
    reason = "std has no API that lists the mounted filesystems"
)]
fn mounted_filesystems() -> Vec<MountedFilesystem> {
    // SAFETY: With a null buffer, `getfsstat` writes nothing and returns the
    // number of mounted filesystems.
    let mounted = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    let Ok(mounted) = usize::try_from(mounted) else {
        return Vec::new();
    };
    let mut entries = Vec::<libc::statfs>::with_capacity(mounted + SPARE_MOUNT_ENTRIES);
    let Ok(buffer_size) = libc::c_int::try_from(entries.capacity() * size_of::<libc::statfs>())
    else {
        return Vec::new();
    };
    // SAFETY: `entries` owns `buffer_size` writable bytes with the alignment
    // of `statfs`.
    let count = unsafe { libc::getfsstat(entries.as_mut_ptr(), buffer_size, libc::MNT_NOWAIT) };
    let Ok(count) = usize::try_from(count) else {
        return Vec::new();
    };
    // SAFETY: `getfsstat` returns the number of records that it wrote at the
    // start of the buffer. `min` keeps the length within the capacity.
    unsafe { entries.set_len(count.min(entries.capacity())) };
    entries
        .iter()
        .filter_map(|entry| {
            let source = c_char_array_to_string(&entry.f_mntfromname)?;
            let target = c_char_array_to_string(&entry.f_mntonname)?;
            Some(MountedFilesystem { source, target })
        })
        .collect()
}

#[expect(
    unsafe_code,
    reason = "`CStr` has no safe constructor for a `c_char` array"
)]
fn c_char_array_to_string<const N: usize>(characters: &[libc::c_char; N]) -> Option<String> {
    // SAFETY: Both callers pass a path array of a `statfs` record that the
    // kernel wrote. The kernel ends each path with a NUL inside the array.
    // `characters` stays borrowed while `value` is in use.
    let value = unsafe { CStr::from_ptr(characters.as_ptr()) };
    value.to_str().ok().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::preferred_device_path;

    #[test]
    fn unavailable_raw_node_falls_back_to_block_path() {
        assert_eq!(
            preferred_device_path("definitely-not-a-real-fsmnt-device"),
            Path::new("/dev/definitely-not-a-real-fsmnt-device")
        );
    }
}
