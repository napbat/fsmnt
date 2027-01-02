//! The `volumes` command: what a volume manager puts together from disks.

use std::io::{self, Write};

use serde::Serialize;

use crate::args::VolumesArgs;
use crate::output::{Output, Report, SCHEMA, Shape};
use crate::size::format_size;

/// The volumes on some disks.
#[derive(Debug, Serialize)]
struct VolumesDocument {
    /// Wire-format version.
    schema: u32,
    /// Document kind.
    kind: &'static str,
    volumes: Vec<VolumeRow>,
    /// The volumes that exist, but that cannot be read.
    unreadable: Vec<UnreadableRow>,
}

#[derive(Debug, Serialize)]
struct VolumeRow {
    manager: String,
    /// What `--managed` takes.
    name: String,
    id: String,
    size_bytes: u64,
    /// The filesystem, if it opens.
    filesystem: Option<String>,
    /// Whether a disk of the volume is missing or has old data.
    degraded: bool,
    /// Whether other volumes or partitions are on this one, so that it has no filesystem.
    holds_volumes: bool,
    /// Why the volume does not open.
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct UnreadableRow {
    manager: String,
    name: String,
    reason: String,
}

/// List the volumes on disks.
///
/// # Errors
///
/// Returns an error if a disk cannot be read, or if a source is a directory.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn handle_volumes(
    args: &VolumesArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use crate::source::{SourceKind, resolve};
    use fsmnt::{Disk, ManagedVolume};

    let disks = if args.sources.is_empty() {
        Disk::drives()?
            .into_iter()
            .filter(|drive| drive.accessible)
            .map(|drive| Disk::drive(drive.id))
            .collect()
    } else {
        args.sources
            .iter()
            .map(|source| resolve(source, SourceKind::Auto)?.disk())
            .collect::<Result<Vec<_>, _>>()?
    };
    let found = ManagedVolume::find(&disks)?;
    let volumes = found
        .volumes
        .iter()
        .map(|volume| {
            let (filesystem, error) = if volume.holds_volumes() {
                (None, None)
            } else {
                match volume.open() {
                    Ok(opened) => (opened.format().map(|format| format.to_string()), None),
                    Err(error) => (None, Some(error.to_string())),
                }
            };
            VolumeRow {
                manager: volume.manager().to_string(),
                name: volume.name().to_string(),
                id: volume.id().to_string(),
                size_bytes: volume.size_bytes(),
                filesystem,
                degraded: volume.is_degraded(),
                holds_volumes: volume.holds_volumes(),
                error,
            }
        })
        .collect();
    let unreadable = found
        .unreadable
        .into_iter()
        .map(|volume| UnreadableRow {
            manager: volume.manager.to_string(),
            name: volume.name,
            reason: volume.reason.to_string(),
        })
        .collect();
    output.emit(&VolumesDocument {
        schema: SCHEMA,
        kind: "volumes",
        volumes,
        unreadable,
    });
    Ok(())
}

/// Volumes need the drives of a supported system.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn handle_volumes(
    _args: &VolumesArgs,
    _output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

impl Report for VolumesDocument {
    const SHAPE: Shape = Shape::Document;

    fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.volumes.is_empty() && self.unreadable.is_empty() {
            return writeln!(out, "No volumes found.");
        }
        writeln!(
            out,
            "{:<8} {:<28} {:>12}  {:<10} STATE",
            "MANAGER", "NAME", "SIZE", "FILESYSTEM"
        )?;
        for volume in &self.volumes {
            let mut state = match (&volume.error, volume.degraded) {
                (Some(error), _) => error.clone(),
                (None, true) => "a disk is missing or has old data".to_string(),
                (None, false) => "ok".to_string(),
            };
            if volume.holds_volumes {
                state.push_str(", holds other volumes");
            }
            let name = if volume.name.is_empty() {
                &volume.id
            } else {
                &volume.name
            };
            writeln!(
                out,
                "{:<8} {name:<28} {:>12}  {:<10} {state}",
                volume.manager,
                format_size(volume.size_bytes),
                volume.filesystem.as_deref().unwrap_or("-"),
            )?;
        }
        for volume in &self.unreadable {
            writeln!(
                out,
                "{:<8} {:<28} {:>12}  {:<10} {}",
                volume.manager, volume.name, "-", "-", volume.reason
            )?;
        }
        Ok(())
    }
}
