//! The `deleted` command: files that the filesystem still describes.

use std::io::{self, BufWriter, Write};

use fsmnt::{DeletedContent, DeletedEvidence, DeletedFile};
use serde::Serialize;
use tracing::{info, warn};

use super::extract::finish;
use crate::args::DeletedArgs;
use crate::output::{Output, SCHEMA};
use crate::progress::ByteProgress;
use crate::source::media::{OpenedMedia, open_media};
use crate::source::resolve;
use crate::warnings::report_substitutions;

/// List the deleted files of a drive or an image, or copy them.
///
/// # Errors
///
/// Returns an error if the source cannot be opened, if its filesystem cannot
/// find deleted files, or if the list or a copy cannot be written.
pub(crate) fn handle_deleted(
    args: &DeletedArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let source = resolve(&args.source, args.source_kind())?;
    let OpenedMedia {
        filesystem,
        substitutions,
    } = open_media(&args.media, &source)?;
    let mut files = filesystem.deleted_files(&mut fsmnt::NoProgress)?;
    if let Some(text) = &args.find {
        let text = text.to_lowercase();
        files.retain(|file| file.path.to_lowercase().contains(&text));
    }
    let found = files.len();
    if !args.all {
        files.retain(|file| file.content == DeletedContent::Free);
    }
    if files.len() < found {
        info!(
            "{} files have lost at least a part of their content; `--all` includes them",
            found - files.len()
        );
    }

    if args.to.is_some() {
        let count = |evidence| {
            let files = files.iter().filter(|file| !file.is_dir);
            files.filter(|file| file.evidence == evidence).count()
        };
        let (earlier, guessed) = (
            count(DeletedEvidence::Earlier),
            count(DeletedEvidence::Guessed),
        );
        if earlier != 0 {
            warn!("{earlier} files come from older metadata, so their last changes can be missing");
        }
        if guessed != 0 {
            warn!("the place of {guessed} files is a guess, so a part of them can be wrong");
        }
    }

    let result = if let Some(target) = &args.to {
        let report = {
            let mut line = ByteProgress::new("copying");
            fsmnt::recover(filesystem.as_ref(), &files, target, &mut |done, total| {
                line.report(done, total)
            })?
        };
        finish(&args.source, target, &report, output)
    } else {
        match write_list(&files, output) {
            // The reader of a pipe, such as `head`, has enough.
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => {
                Err(format!("cannot write the list: {error}").into())
            }
            _ => Ok(()),
        }
    };
    if let Some(stats) = substitutions {
        report_substitutions(&stats);
    }
    result
}

/// One file, as a line of JSON.
#[derive(Serialize)]
struct DeletedEvent<'a> {
    /// Wire-format version.
    schema: u32,
    /// Event name.
    event: &'static str,
    /// The path that the file had.
    path: &'a str,
    /// Whether a directory above the file is gone.
    orphan: bool,
    directory: bool,
    size_bytes: u64,
    modified: Option<String>,
    /// `free`, `partly-reused`, `reused`, `unknown` or `record-reused`.
    content: &'static str,
    /// Whether the size and the place of the content are the `last` ones, come from an
    /// `earlier` state, or are `guessed`.
    evidence: &'static str,
}

fn write_list(files: &[DeletedFile], output: Output) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    for file in files {
        let content = match file.content {
            DeletedContent::Free => "free",
            DeletedContent::PartlyReused => "partly-reused",
            DeletedContent::Reused => "reused",
            DeletedContent::Unknown => "unknown",
            DeletedContent::RecordReused => "record-reused",
        };
        let evidence = match file.evidence {
            DeletedEvidence::Last => "last",
            DeletedEvidence::Earlier => "earlier",
            DeletedEvidence::Guessed => "guessed",
        };
        match output {
            Output::Json => {
                serde_json::to_writer(
                    &mut out,
                    &DeletedEvent {
                        schema: SCHEMA,
                        event: "deleted",
                        path: &file.path,
                        orphan: file.is_orphan,
                        directory: file.is_dir,
                        size_bytes: file.size,
                        modified: file.modified.map(|time| time.to_rfc3339()),
                        content,
                        evidence,
                    },
                )?;
                writeln!(out)?;
            }
            Output::Human => {
                let start = if file.is_orphan { "<orphan>/" } else { "" };
                let end = if file.is_dir { "/" } else { "" };
                writeln!(
                    out,
                    "{content:13} {evidence:7} {:>14}  {start}{}{end}",
                    file.size, file.path
                )?;
            }
        }
    }
    out.flush()
}
