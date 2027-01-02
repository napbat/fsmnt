//! The `mount` subcommand: one option set, three kinds of source.
//!
//! Resolving the source comes first, because it decides which options mean
//! anything ([`check_options`]) and which opener runs. Locating the
//! filesystem inside it is then the same question for an image and a drive
//! — a partition ordinal, a scanned ordinal, or a byte offset — and only
//! the function that answers it differs.

use std::path::Path;

use fsmnt::{DirFilesystem, MountAccess};

use super::media::{MEDIA, check_media_options, open_drive, open_image};
use super::output::{MountReport, Output, SourceRef, media_size};
use super::source::{Source, SourceKind, check_applicability, resolve};
use super::{block_on_mount, ensure_unix_mountpoint, fs_label};
use crate::cli::args::MountArgs;

/// Options that change the source. No format driver can write yet.
const DIRECTORY: &[SourceKind] = &[SourceKind::Directory];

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
    match &source {
        Source::Directory(path) => mount_directory(args, &source, path, output),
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
pub(super) fn check_options(
    args: &MountArgs,
    source: &Source,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_applicability(
        source,
        &[
            ("--read-write", args.read_write, DIRECTORY),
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

/// Mount a filesystem inside a raw, EWF, VHD, or VHDX image.
fn mount_image(
    args: &MountArgs,
    source: &Source,
    path: &Path,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (opened, location) = open_image(&args.media, source, path, args.fstab.as_deref())?;
    ensure_unix_mountpoint(&args.mountpoint)?;

    let volname = args.volname.clone().unwrap_or_else(|| {
        path.file_stem().map_or_else(
            || "fsmnt-image".to_string(),
            |stem| stem.to_string_lossy().into_owned(),
        )
    });
    let label = fs_label(opened.detected);

    let report = MountReport {
        source: SourceRef::new(source),
        filesystem: label,
        volname,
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
    Err(super::NO_DRIVE_SUPPORT.into())
}
