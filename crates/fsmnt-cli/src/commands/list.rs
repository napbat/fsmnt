//! The `list` subcommand: each path of a filesystem, without a mount.
//!
//! A volume can have millions of files, so the entries do not go through
//! [`Output::emit`] one at a time. The command writes them to one buffer, in
//! the form that [`Output`] selects.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use fsmnt::{FsEntryFlags, FsTree, TreeEntry};
use serde::Serialize;
use tracing::{info, warn};

use crate::args::ListArgs;
use crate::output::{Output, SCHEMA};
use crate::source::media::{check_media_options, open_drive, open_image, open_managed};
use crate::source::{Source, refuse_directory, resolve};
use crate::warnings::{report_substitutions, warn_notices};

/// Stands for the directory that is gone. No Windows name can have a `<`.
const ORPHAN: &str = "<orphan>/";

/// List the files and directories of a drive or an image.
///
/// # Errors
///
/// Returns an error if the source is a directory, if the filesystem cannot be
/// opened or read, or if the list cannot be written.
pub(crate) fn handle_list(
    args: &ListArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let source = resolve(&args.source, args.source_kind())?;
    check_media_options(&args.media, &source)?;
    let (mut filesystem, substitutions) = match &source {
        Source::Image(_) | Source::Drive(_) if let Some(name) = &args.media.managed => {
            let volume = open_managed(&args.media, &source, name)?;
            (volume.into_filesystem(), None)
        }
        Source::Directory(path) => return Err(refuse_directory(path)),
        Source::Image(path) => {
            let (opened, _) = open_image(&args.media, &source, path, None)?;
            (opened.filesystem, opened.substitutions)
        }
        Source::Drive(drive) => {
            let (opened, _) = open_drive(&args.media, &source, drive, None)?;
            (opened.filesystem, opened.substitutions)
        }
    };
    warn_notices(&filesystem.notices());
    let tree = filesystem.tree()?;
    if tree.unreadable() > 0 {
        warn!(
            "{} directories or file records could not be read; the list does not have their content",
            tree.unreadable()
        );
    }

    let written = match &args.output {
        Some(path) => create(path).and_then(|file| write_list(&tree, args.all, output, file)),
        None => write_list(&tree, args.all, output, io::stdout().lock()),
    };
    match written {
        Ok(count) => info!("listed {count} files and directories"),
        // The reader of a pipe, such as `head`, has enough.
        Err(error) if args.output.is_none() && error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => return Err(format!("cannot write the list: {error}").into()),
    }
    if let Some(stats) = substitutions {
        report_substitutions(&stats);
    }
    Ok(())
}

fn create(path: &Path) -> io::Result<File> {
    File::create(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

/// One entry, as a line of JSON.
#[derive(Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent key of the JSON object"
)]
struct ListedEvent<'a> {
    /// Wire-format version.
    schema: u32,
    /// Event name.
    event: &'static str,
    /// Path below the root, with `/` between the names.
    path: &'a str,
    /// Whether the entry is a directory.
    directory: bool,
    /// Length of the content.
    size_bytes: u64,
    /// Bytes that the file uses on the disk, if the filesystem tells.
    allocated_bytes: Option<u64>,
    /// Time of the last change, in RFC 3339 form.
    modified: Option<String>,
    /// Number of the file in its filesystem. Hard links have the same one.
    file_id: Option<u64>,
    /// Whether another entry before this one has the same content.
    hard_link: bool,
    /// Whether the filesystem uses the file for itself.
    system: bool,
    /// Whether the directory of the entry is gone. `path` then starts at the
    /// first directory that still exists.
    orphan: bool,
}

/// Writes each entry, and returns their number.
fn write_list(tree: &FsTree, all: bool, output: Output, target: impl Write) -> io::Result<u64> {
    let mut target = BufWriter::with_capacity(256 * 1024, target);
    let mut count = 0;
    let mut write = |path: &str, entry: TreeEntry<'_>| -> io::Result<()> {
        let metadata = entry.metadata();
        let system = metadata.flags.contains(FsEntryFlags::SYSTEM_FILE);
        if system && !all {
            return Ok(());
        }
        count += 1;
        match output {
            Output::Json => serde_json::to_writer(
                &mut target,
                &ListedEvent {
                    schema: SCHEMA,
                    event: "entry",
                    path,
                    directory: metadata.is_dir,
                    size_bytes: metadata.size,
                    allocated_bytes: metadata.allocated,
                    modified: metadata.modified.map(|time| time.to_rfc3339()),
                    file_id: metadata.file_id,
                    hard_link: metadata.flags.contains(FsEntryFlags::HARD_LINK),
                    system,
                    orphan: entry.is_orphan(),
                },
            )?,
            Output::Human => {
                if entry.is_orphan() {
                    target.write_all(ORPHAN.as_bytes())?;
                }
                target.write_all(path.as_bytes())?;
                if metadata.is_dir {
                    target.write_all(b"/")?;
                }
            }
        }
        target.write_all(b"\n")
    };

    tree.for_each_path(&mut write)?;
    let orphans = tree.entries().filter(|entry| entry.is_orphan());
    if all {
        for orphan in orphans {
            write(&orphan.path(), orphan)?;
        }
    } else {
        let count = orphans.count();
        if count > 0 {
            info!("{count} entries have no directory any more; `--all` lists them");
        }
    }
    target.flush()?;
    Ok(count)
}
