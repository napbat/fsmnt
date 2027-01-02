//! The `mount` subcommand: one option set, three kinds of source.
//!
//! Resolving the source comes first, because it decides which options mean
//! anything ([`check_options`]) and which opener runs. Locating the
//! filesystem inside it is then the same question for an image and a drive
//! — a partition ordinal, a scanned ordinal, or a byte offset — and only
//! the function that answers it differs.

pub(crate) mod detach;

use std::path::Path;

use tracing::{info, warn};

use fsmnt::{DirFilesystem, MountAccess, MountConfig};

use crate::args::MountArgs;
use crate::output::{
    BestEffort, MountReport, MountedEvent, OpenedEvent, Output, SourceRef, UnmountedEvent,
    media_size,
};
use crate::source::media::{MEDIA, check_media_options, open_drive, open_image, open_managed};
use crate::source::{Source, SourceKind, check_applicability, resolve};
use crate::warnings::{report_substitutions, warn_notices};

/// The sources that can change. The library does not write to a drive.
const WRITABLE: &[SourceKind] = &[SourceKind::Directory, SourceKind::Image];

/// Mount whatever `SOURCE` names, and block until the volume is released.
///
/// # Errors
///
/// Returns an error if the source cannot be resolved, an option does not
/// apply to what it resolved to, the filesystem cannot be located or
/// opened, or the mount backend refuses the mountpoint.
pub(crate) fn handle_mount(
    args: &MountArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let source = resolve(&args.source, args.source_kind())?;
    check_options(args, &source)?;
    if let Some(name) = &args.media.managed {
        return mount_managed(args, &source, name, output);
    }
    match &source {
        Source::Directory(path) => mount_directory(args, &source, path, output),
        Source::Image(path) if args.read_write => mount_writable_image(args, &source, path, output),
        Source::Image(path) => mount_image(args, &source, path, output),
        Source::Drive(drive) => mount_drive(args, &source, drive, output),
    }
}

/// Refuse the options this source kind has no use for.
///
/// clap already rejects the combinations that are wrong on their own
/// (`--offset` with `--partition`, `--member` without `--raw`); this is the
/// other half, where the option is fine but the source is not the kind it
/// was written for.
pub(crate) fn check_options(
    args: &MountArgs,
    source: &Source,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_applicability(
        source,
        &[
            ("--read-write", args.read_write, WRITABLE),
            ("--repair", args.repair, &[SourceKind::Image]),
            (
                "--unproven-writes",
                args.unproven_writes,
                &[SourceKind::Image],
            ),
            ("--fstab", args.fstab.is_some(), MEDIA),
        ],
    )?;
    check_media_options(&args.media, source)
}

/// Expose a host directory as a volume of its own.
fn mount_directory(
    args: &MountArgs,
    source: &Source,
    path: &Path,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ensure_unix_mountpoint(&args.mountpoint)?;

    let volname = args.volname.clone().unwrap_or_else(|| {
        path.file_name().map_or_else(
            || "fsmnt".to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
    });
    let (fs, access) = if args.read_write {
        (DirFilesystem::new_writable(path), MountAccess::ReadWrite)
    } else {
        (DirFilesystem::new(path), MountAccess::ReadOnly)
    };
    // A directory is already a filesystem, so none of the questions a medium
    // raises — where the filesystem starts, which table said so, how much of
    // it is present — has an answer here.
    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: "directory",
        volname,
        fsname: args
            .fsname
            .clone()
            .unwrap_or_else(|| "fsmnt-dir".to_string()),
        offset: None,
        partition: None,
        size_bytes: None,
        access,
        layout_origin: None,
        truncated_by: None,
        head_absent: None,
    };
    block_on_mount(Box::new(fs), &args.mountpoint, &report, None, output)
}

/// Mount a volume that is on one disk or on several.
fn mount_managed(
    args: &MountArgs,
    source: &Source,
    name: &str,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if args.fstab.is_some() {
        return Err("--fstab does not work with --managed".into());
    }
    let volume = open_managed(&args.media, source, name)?;
    ensure_unix_mountpoint(&args.mountpoint)?;
    let label = volume.format().map_or("unknown", fs_label);
    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: label,
        volname: args.volname.clone().unwrap_or_else(|| name.to_string()),
        fsname: args.fsname.clone().unwrap_or_else(|| label.to_string()),
        offset: None,
        partition: None,
        size_bytes: volume.size_bytes(),
        access: MountAccess::ReadOnly,
        layout_origin: None,
        truncated_by: None,
        head_absent: None,
    };
    block_on_mount(
        volume.into_filesystem(),
        &args.mountpoint,
        &report,
        None,
        output,
    )
}

/// Mount a filesystem inside a raw, EWF, VHD, or VHDX image.
fn mount_image(
    args: &MountArgs,
    source: &Source,
    path: &Path,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (opened, location) = open_image(&args.media, source, path, args.fstab.as_deref())?;
    ensure_unix_mountpoint(&args.mountpoint)?;

    let label = fs_label(opened.detected);

    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: label,
        volname: image_name(args, path),
        fsname: args.fsname.clone().unwrap_or_else(|| label.to_string()),
        offset: Some(opened.offset),
        partition: args.media.partition,
        size_bytes: media_size(opened.size_bytes),
        access: MountAccess::ReadOnly,
        layout_origin: opened.layout_origin,
        truncated_by: opened.truncated_by,
        head_absent: location.head_absent(),
    };
    block_on_mount(
        opened.filesystem,
        &args.mountpoint,
        &report,
        opened.substitutions,
        output,
    )
}

/// The label of a volume from an image.
fn image_name(args: &MountArgs, path: &Path) -> String {
    args.volname.clone().unwrap_or_else(|| {
        path.file_stem().map_or_else(
            || "fsmnt-image".to_string(),
            |stem| stem.to_string_lossy().into_owned(),
        )
    })
}

/// Mount a filesystem inside an image so that programs can change it.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn mount_writable_image(
    args: &MountArgs,
    source: &Source,
    path: &Path,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let partitions = source.disk()?.partitions()?;
    let partition = match (args.media.partition, partitions.as_slice()) {
        (None, [only]) => only,
        (None, _) => {
            return Err(format!(
                "{} has {} partitions; choose one with --partition",
                path.display(),
                partitions.len()
            )
            .into());
        }
        (Some(index), all) => all
            .get(index)
            .ok_or_else(|| format!("{} has no partition {index}", path.display()))?,
    };
    let options = fsmnt::driver::FilesystemOpenOptions::new()
        .with_repair(args.repair)
        .with_unproven_writes(args.unproven_writes);
    let volume = partition.open_writable_with_options(&options)?;
    ensure_unix_mountpoint(&args.mountpoint)?;
    let label = volume.format().map_or("unknown", fs_label);
    let layout = partition.layout();
    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: label,
        volname: image_name(args, path),
        fsname: args.fsname.clone().unwrap_or_else(|| label.to_string()),
        offset: Some(layout.offset),
        partition: args.media.partition,
        size_bytes: volume.size_bytes(),
        access: MountAccess::ReadWrite,
        layout_origin: None,
        truncated_by: None,
        head_absent: None,
    };
    block_on_mount(
        volume.into_filesystem(),
        &args.mountpoint,
        &report,
        None,
        output,
    )
}

/// The library needs a supported system for its disks.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn mount_writable_image(
    _args: &MountArgs,
    _source: &Source,
    _path: &Path,
    _output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

/// Mount a filesystem on a physical drive.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn mount_drive(
    args: &MountArgs,
    source: &Source,
    drive: &fsmnt::device::HostDriveId,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use fsmnt::HostDrives;
    use fsmnt::device::HostDriveEnumerator;

    let (opened, location) = open_drive(&args.media, source, drive, args.fstab.as_deref())?;
    ensure_unix_mountpoint(&args.mountpoint)?;

    let volname = args.volname.clone().unwrap_or_else(|| {
        HostDrives::get_drive_info(drive)
            .ok()
            .and_then(|info| info.model)
            .unwrap_or_else(|| drive.to_string())
    });
    let label = fs_label(opened.detected);
    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: label,
        volname,
        fsname: args.fsname.clone().unwrap_or_else(|| label.to_string()),
        // A drive partition is located by ordinal or by the offset the
        // command line gave; there is no offset to report for the logical
        // volume the operating system laid over it.
        offset: args.media.offset.and(location.offset()),
        partition: args.media.partition,
        size_bytes: media_size(opened.size_bytes),
        access: MountAccess::ReadOnly,
        layout_origin: opened.layout_origin,
        truncated_by: opened.truncated_by,
        head_absent: location.head_absent(),
    };
    block_on_mount(
        opened.filesystem,
        &args.mountpoint,
        &report,
        opened.substitutions,
        output,
    )
}

/// Physical drives cannot be opened on this platform.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn mount_drive(
    _args: &MountArgs,
    _source: &Source,
    _drive: &fsmnt::device::HostDriveId,
    _output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

/// On Unix the mountpoint is a directory; create it if needed.
#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "only Unix can fail here, and one signature keeps the callers the same"
    )
)]
pub(crate) fn ensure_unix_mountpoint(
    mountpoint: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(unix)]
    if !std::path::Path::new(mountpoint).exists() {
        std::fs::create_dir_all(mountpoint)?;
    }
    #[cfg(not(unix))]
    let _ = mountpoint;
    Ok(())
}

/// Mount `fs` and block until the mount ends.
///
/// `report` is what the mount already established about itself — where the
/// filesystem was, how it was located, what the medium is short of — which
/// the backend needs the labels from and which `--json` emits as the
/// `opened` event. `substitutions` is the best-effort-read counter of the
/// source, when that mode is on; what it accumulated is reported once the
/// mount ends, since that is when the caller knows how much of what they
/// copied was really there.
pub(crate) fn block_on_mount(
    fs: Box<dyn fsmnt::TargetFilesystem>,
    mountpoint: &str,
    report: &MountReport,
    substitutions: Option<std::sync::Arc<fsmnt::device::ReadSubstitutions>>,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mp_display = mountpoint.to_string();
    // Anything the driver did that departs from a plain open — a backup
    // boot sector or superblock standing in for the primary, a degraded
    // mode — is said out loud before the volume appears, so a scripted
    // mount leaves that fact in its log even at `-q`.
    let notices = fs.notices();
    warn_notices(&notices);
    output.emit(&OpenedEvent::new(report, notices));
    if substitutions.is_some() {
        warn!(
            "best-effort reads are on — data the source cannot provide is served as zeros; a \
             summary follows when the volume is unmounted"
        );
    }
    info!("mounting {} volume at {mountpoint}", report.filesystem);
    let config = MountConfig::new(&report.fsname, &report.volname)
        .with_total_bytes(report.size_bytes.unwrap_or(0))
        .with_access(report.access);
    fsmnt::mount(fs, mountpoint, &config, move || {
        // The pid is this process: it is the one holding the mount, and
        // the one `fsmnt unmount` releases it from.
        output.emit(&MountedEvent::foreground(&mp_display, std::process::id()));
    })?;
    let best_effort = substitutions.as_deref().map(BestEffort::new);
    output.emit(&UnmountedEvent::new(mountpoint, best_effort));
    if let Some(stats) = substitutions {
        report_substitutions(&stats);
    }
    Ok(())
}

/// Filesystem type label for a detected boot sector.
pub(crate) fn fs_label(detected: fsmnt::device::DetectedBootSector) -> &'static str {
    use fsmnt::device::DetectedBootSector as D;
    match detected {
        D::Ntfs => "ntfs",
        D::BitLocker => "bitlocker+ntfs",
        D::Fat12 => "fat12",
        D::Fat16 => "fat16",
        D::Fat32 => "fat32",
        D::ExFat => "exfat",
        D::Ext => "extfs",
        D::Apfs => "apfs",
        D::Btrfs => "btrfs",
        D::F2fs => "f2fs",
        D::Qnx6 => "qnx6",
        D::MbrPartitioned | D::GptPartitioned | D::Unknown => "unknown",
    }
}
