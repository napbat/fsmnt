//! Opening the filesystem inside an image or a drive.
//!
//! `mount`, `list` and `extract` take the same options for this ([`MediaOptions`]), so
//! that a filesystem one of them finds is a filesystem the other one finds.

use std::path::Path;

use tracing::info;

use crate::args::MediaOptions;
use crate::size::DEFAULT_SECTOR_SIZE;
use crate::source::refuse_directory;
use crate::source::{Source, SourceKind, check_applicability, resolve};
use crate::warnings::{warn_if_truncated, warn_layout_origin, warn_notices};

/// Options that describe a filesystem inside a medium: an image or a drive,
/// never a host directory that already is one.
pub(crate) const MEDIA: &[SourceKind] = &[SourceKind::Image, SourceKind::Drive];

/// Options that only exist because an operating system has its own view of
/// a drive's partitions.
const DRIVE_ONLY: &[SourceKind] = &[SourceKind::Drive];

/// A filesystem for a command that reads it at once, without a mount.
pub(crate) struct OpenedMedia {
    pub(crate) filesystem: Box<dyn fsmnt::TargetFilesystem>,
    /// The counter of `--best-effort-reads`.
    pub(crate) substitutions: Option<std::sync::Arc<fsmnt::device::ReadSubstitutions>>,
}

/// Opens the filesystem that the options select, and shows its notices.
///
/// # Errors
///
/// Returns an error if the source is a directory, if an option does not apply to
/// it, or if the filesystem cannot be opened.
pub(crate) fn open_media(
    media: &MediaOptions,
    source: &Source,
) -> Result<OpenedMedia, Box<dyn std::error::Error + Send + Sync>> {
    check_media_options(media, source)?;
    let opened = match source {
        Source::Directory(path) => return Err(refuse_directory(path)),
        Source::Image(_) | Source::Drive(_) if let Some(name) = &media.managed => OpenedMedia {
            filesystem: open_managed(media, source, name)?.into_filesystem(),
            substitutions: None,
        },
        Source::Image(path) => {
            let (opened, _) = open_image(media, source, path, None)?;
            OpenedMedia {
                filesystem: opened.filesystem,
                substitutions: opened.substitutions,
            }
        }
        Source::Drive(drive) => {
            let (opened, _) = open_drive(media, source, drive, None)?;
            OpenedMedia {
                filesystem: opened.filesystem,
                substitutions: opened.substitutions,
            }
        }
    };
    warn_notices(&opened.filesystem.notices());
    Ok(opened)
}

/// Refuse the options that this source kind has no use for.
///
/// # Errors
///
/// Returns an error for the first option that is set and does not apply.
pub(crate) fn check_media_options(
    media: &MediaOptions,
    source: &Source,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filesystem = &media.filesystem;
    check_applicability(
        source,
        &[
            ("--partition", media.partition.is_some(), MEDIA),
            ("--offset", media.offset.is_some(), MEDIA),
            ("--managed", media.managed.is_some(), MEDIA),
            ("--scan", media.scan, MEDIA),
            ("--sector-size", media.sector_size.is_some(), MEDIA),
            ("--raw", media.raw, DRIVE_ONLY),
            ("--volume", media.volume.is_some(), DRIVE_ONLY),
            ("--member", !media.member.is_empty(), DRIVE_ONLY),
            (
                "--recovery-password",
                media.recovery_password.is_some(),
                MEDIA,
            ),
            ("--bek-file", media.bek_file.is_some(), MEDIA),
            ("--fs-root", filesystem.fs_root.is_some(), MEDIA),
            ("--no-journal-replay", filesystem.no_journal_replay, MEDIA),
            (
                "--backup-superblock",
                filesystem.backup_superblock.is_some(),
                MEDIA,
            ),
            ("--salvage", filesystem.salvage, MEDIA),
            ("--fscrypt-key", !filesystem.fscrypt_key.is_empty(), MEDIA),
            ("--best-effort-reads", filesystem.best_effort_reads, MEDIA),
        ],
    )
}

/// Open a filesystem inside a raw, EWF, VHD, or VHDX image.
///
/// # Errors
///
/// Returns an error if no filesystem is at the location, or if it does not open.
pub(crate) fn open_image(
    media: &MediaOptions,
    source: &Source,
    path: &Path,
    fstab: Option<&str>,
) -> Result<(fsmnt::OpenedImage, Location), Box<dyn std::error::Error + Send + Sync>> {
    let drivers = build_registry(media.recovery_password.clone(), media.bek_file.as_deref())?;
    let mut options = fsmnt::ImageOpenOptions::new()
        .with_filesystem_options(media.filesystem.open_options())
        .with_best_effort_reads(media.filesystem.best_effort_reads);
    if let Some(sector_size) = media.sector_size {
        options = options.with_sector_size(sector_size);
    }
    if media.scan {
        options = options.with_scan(media.stride);
    }
    let location = requested_location(media)?;
    options = match media.partition {
        Some(partition) => options.with_partition(partition),
        None => match location {
            Location::Offset(offset) => options.with_offset(offset),
            Location::HeadAbsent(bytes) => {
                warn_head_absent(bytes, media.filesystem.best_effort_reads);
                options.with_head_absent(bytes)
            }
        },
    };

    let opened = match fstab {
        Some(fstab) => {
            let opened = fsmnt::open_image_with_fstab(path, &drivers, options, fstab)?;
            info!("composed child mounts from {fstab}");
            opened
        }
        None => fsmnt::open_image_with_options(path, &drivers, options)?,
    };
    info!(
        "detected {:?} at offset {} in {} image {}",
        opened.detected,
        opened.offset,
        opened.format,
        path.display(),
    );
    warn_layout_origin(opened.layout_origin, media.partition, source);
    warn_if_truncated(opened.truncated_by, opened.size_bytes, "image");
    Ok((opened, location))
}

/// Open a filesystem on a physical drive.
///
/// # Errors
///
/// Returns an error if no filesystem is at the location, or if it does not open.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn open_drive(
    media: &MediaOptions,
    source: &Source,
    drive: &fsmnt::device::HostDriveId,
    fstab: Option<&str>,
) -> Result<(fsmnt::OpenedPartition, Location), Box<dyn std::error::Error + Send + Sync>> {
    use fsmnt::device::{LogicalVolumeId, SourceOrigin, SourceSelection};

    let drivers = build_registry(media.recovery_password.clone(), media.bek_file.as_deref())?;
    let selection = if media.raw {
        SourceSelection::Raw {
            additional_partitions: media
                .member
                .iter()
                .map(|member| parse_partition_address(member))
                .collect::<Result<Vec<_>, _>>()?,
        }
    } else if let Some(volume) = media.volume.as_deref() {
        SourceSelection::Logical(LogicalVolumeId::new(volume))
    } else {
        SourceSelection::Auto
    };
    let mut options = fsmnt::PartitionOpenOptions::new()
        .with_source(selection)
        .with_filesystem_options(media.filesystem.open_options())
        .with_best_effort_reads(media.filesystem.best_effort_reads);
    if let Some(sector_size) = media.sector_size {
        options = options.with_sector_size(sector_size);
    }
    if media.scan {
        options = options.with_scan(media.stride);
    }

    let location = requested_location(media)?;
    let opened = open_drive_location(media, source, drive, &drivers, options, fstab, location)?;
    match &opened.source {
        SourceOrigin::Logical(volume) => info!("opened logical volume {}", volume.id()),
        SourceOrigin::Raw(extents) => info!("opened {} raw physical member(s)", extents.len()),
    }
    warn_layout_origin(opened.layout_origin, media.partition, source);
    warn_if_truncated(opened.truncated_by, opened.size_bytes, "partition");
    Ok((opened, location))
}

/// Physical drives cannot be opened on this platform.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn open_drive(
    _media: &MediaOptions,
    _source: &Source,
    _drive: &fsmnt::device::HostDriveId,
    _fstab: Option<&str>,
) -> Result<(fsmnt::OpenedPartition, Location), Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

/// Opens the volume that `--managed` names, on the source and on the disks of
/// `--with`.
///
/// # Errors
///
/// Returns an error if a disk cannot be read, if no volume or more than one has
/// the name, or if its filesystem does not open.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn open_managed(
    media: &MediaOptions,
    source: &Source,
    name: &str,
) -> Result<fsmnt::Volume, Box<dyn std::error::Error + Send + Sync>> {
    let drivers = std::sync::Arc::new(build_registry(
        media.recovery_password.clone(),
        media.bek_file.as_deref(),
    )?);
    let mut disks = vec![source.disk()?];
    for other in &media.with {
        disks.push(resolve(other, SourceKind::Auto)?.disk()?);
    }
    let disks: Vec<_> = disks
        .into_iter()
        .map(|disk| disk.with_drivers(std::sync::Arc::clone(&drivers)))
        .collect();
    let found = fsmnt::ManagedVolume::find(&disks)?;
    let mut matches = found
        .volumes
        .iter()
        .filter(|volume| volume.name() == name || volume.id() == name);
    let volume = match (matches.next(), matches.next()) {
        (Some(volume), None) => volume,
        (Some(_), Some(_)) => {
            return Err(format!(
                "more than one volume has the name {name}; use the identifier that `fsmnt volumes` prints"
            )
            .into());
        }
        (None, _) => {
            if let Some(volume) = found.unreadable.iter().find(|volume| volume.name == name) {
                return Err(format!("{name} cannot be read: {}", volume.reason).into());
            }
            return Err(
                format!("no volume has the name {name}; list them with `fsmnt volumes`").into(),
            );
        }
    };
    if volume.is_degraded() {
        tracing::warn!(
            "a disk of {name} is missing or has old data; its bytes come from the other disks"
        );
    }
    Ok(volume.open_with_options(&media.filesystem.open_options())?)
}

/// Volumes need the drives of a supported system.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn open_managed(
    _media: &MediaOptions,
    _source: &Source,
    _name: &str,
) -> Result<fsmnt::Volume, Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

/// Where `--offset` puts the filesystem relative to the medium.
///
/// The two directions are different enough to be worth separate names: an
/// offset selects a window inside bytes that exist, an absent head declares
/// that bytes in front of the medium do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Location {
    /// The filesystem starts this many bytes into the medium.
    Offset(u64),
    /// The medium starts this many bytes into the filesystem.
    HeadAbsent(u64),
}

impl Location {
    /// The bytes of the filesystem this medium does not begin with, which a
    /// report has to state because a mount that succeeds otherwise looks
    /// like a mount that found everything.
    pub(crate) const fn head_absent(self) -> Option<u64> {
        match self {
            Self::HeadAbsent(bytes) => Some(bytes),
            Self::Offset(_) => None,
        }
    }

    /// The offset within the medium, when the filesystem has one.
    pub(crate) const fn offset(self) -> Option<u64> {
        match self {
            Self::Offset(offset) => Some(offset),
            Self::HeadAbsent(_) => None,
        }
    }
}

/// The location `--offset` asks for, or the start of the media.
fn requested_location(
    media: &MediaOptions,
) -> Result<Location, Box<dyn std::error::Error + Send + Sync>> {
    let Some(offset) = media.offset else {
        return Ok(Location::Offset(0));
    };
    let bytes = offset
        .magnitude()
        .resolve(media.sector_size.unwrap_or(DEFAULT_SECTOR_SIZE))?;
    Ok(if offset.is_negative() {
        Location::HeadAbsent(bytes)
    } else {
        Location::Offset(bytes)
    })
}

/// Say, before the volume appears, that part of this filesystem was never
/// acquired.
///
/// A mount that succeeds looks like a mount that found everything. It did
/// not: whatever lived in the absent head — the primary superblock, the
/// inode tables and file data of the first block groups — is gone, and a
/// report written from this volume has to say so.
fn warn_head_absent(bytes: u64, best_effort_reads: bool) {
    let reads = if best_effort_reads {
        "are served as zeros and counted"
    } else {
        "fail"
    };
    tracing::warn!(
        "the medium begins {bytes} bytes into this filesystem; those bytes are absent — metadata \
         and files that lived there are gone, and reads into them {reads}"
    );
}

/// Open the drive at whichever location the command line named.
///
/// A byte offset reads the drive physically, so no partition table is
/// consulted and no logical volume exists; an ordinal — from the table or
/// from a scan — goes through the ordinary partition opener. With neither,
/// the drive has to start with a filesystem itself.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn open_drive_location(
    media: &MediaOptions,
    source: &Source,
    drive: &fsmnt::device::HostDriveId,
    drivers: &fsmnt::driver::DriverRegistry,
    options: fsmnt::PartitionOpenOptions,
    fstab: Option<&str>,
    location: Location,
) -> Result<fsmnt::OpenedPartition, Box<dyn std::error::Error + Send + Sync>> {
    use fsmnt::HostDrives;

    if media.offset.is_some() {
        // The image composer accepts any location because it re-derives the
        // siblings from the layout; the device one is written against an
        // ordinal, and an offset is not one.
        if fstab.is_some() {
            return Err(
                "--fstab needs a partition ordinal on a drive; use --partition (list them with \
                 `fsmnt partitions DRIVE`)"
                    .into(),
            );
        }
        // A negative offset is not a place on the drive: the drive is the
        // tail of a filesystem that started before it, so the opener is
        // given offset 0 and told how much of the volume is missing.
        return match location {
            Location::Offset(offset) => Ok(fsmnt::open_device_at_offset::<HostDrives>(
                drive, offset, drivers, options,
            )?),
            Location::HeadAbsent(bytes) => {
                warn_head_absent(bytes, media.filesystem.best_effort_reads);
                Ok(fsmnt::open_device_at_offset::<HostDrives>(
                    drive,
                    0,
                    drivers,
                    options.with_head_absent(bytes),
                )?)
            }
        };
    }

    let partition = match media.partition {
        Some(partition) => partition,
        None => whole_drive_partition(media, source, drive)?,
    };
    match fstab {
        Some(fstab) => {
            let opened = fsmnt::open_device_partition_with_fstab::<HostDrives>(
                drive, partition, drivers, options, fstab,
            )?;
            info!("composed child mounts from {fstab}");
            Ok(opened)
        }
        None => Ok(fsmnt::open_device_partition_with_options::<HostDrives>(
            drive, partition, drivers, options,
        )?),
    }
}

/// The ordinal to open when the caller named no location at all.
///
/// An unpartitioned drive is mounted whole, exactly as an unpartitioned
/// image is. A partitioned one is refused rather than guessed at: the old
/// `mount-device` default of partition 0 usually landed on the EFI system
/// partition, which is a 100 MB FAT nobody asked for.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn whole_drive_partition(
    media: &MediaOptions,
    source: &Source,
    drive: &fsmnt::device::HostDriveId,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    use fsmnt::{DriveLayoutOptions, HostDrives, LayoutKind};

    let mut options = DriveLayoutOptions::new();
    if let Some(sector_size) = media.sector_size {
        options = options.with_sector_size(sector_size);
    }
    let layout = fsmnt::drive_layout::<HostDrives>(drive, options)?;
    let table = match layout.kind {
        LayoutKind::Bare(_) | LayoutKind::Unknown | LayoutKind::Scanned => return Ok(0),
        LayoutKind::Gpt => "GPT",
        LayoutKind::Mbr => "MBR",
    };
    Err(format!(
        "{source} contains a {table} partition table; select a partition with `--partition N` \
         (see `fsmnt partitions {source}`)"
    )
    .into())
}

/// Parse a `DRIVE:PARTITION` raw-member argument.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn parse_partition_address(
    value: &str,
) -> Result<fsmnt::device::PartitionAddress, Box<dyn std::error::Error + Send + Sync>> {
    let (drive, partition) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid raw member '{value}'; expected DRIVE:PARTITION"))?;
    if drive.is_empty() {
        return Err(format!("invalid raw member '{value}'; drive ID is empty").into());
    }
    let partition = partition
        .parse::<usize>()
        .map_err(|error| format!("invalid partition ordinal in raw member '{value}': {error}"))?;
    Ok(fsmnt::device::PartitionAddress::new(
        fsmnt::device::HostDriveId::new(drive),
        partition,
    ))
}

/// Build the driver registry, attaching any supplied `BitLocker`
/// credentials.
///
/// Credentials ride on the driver because `FilesystemDriver::open` takes no
/// credentials parameter.  A driver with none still unlocks volumes whose
/// protection is suspended, via the clear key.
pub(crate) fn build_registry(
    recovery_password: Option<String>,
    bek_file: Option<&std::path::Path>,
) -> Result<fsmnt::driver::DriverRegistry, Box<dyn std::error::Error + Send + Sync>> {
    use fsmnt::drivers::{BitLockerDriver, registry_with_bitlocker};

    let mut bitlocker = BitLockerDriver::new();
    if let Some(password) = recovery_password {
        bitlocker = bitlocker.with_recovery_password(password);
    }
    if let Some(path) = bek_file {
        bitlocker = bitlocker.with_bek_file(
            std::fs::read(path)
                .map_err(|e| format!("failed to read BEK file '{}': {e}", path.display()))?,
        );
    }
    Ok(registry_with_bitlocker(bitlocker))
}
