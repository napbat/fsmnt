//! The `extract` command: copies of files, without a mount.

mod sidecar;

use std::io::{self, Write};
use std::path::Path;

use fsmnt::ExtractReport;
use serde::Serialize;

use self::sidecar::Sidecar;
use crate::args::ExtractArgs;
use crate::output::{Output, Report, SCHEMA, Shape};
use crate::progress::ByteProgress;
use crate::size::format_size_precise;
use crate::source::media::{OpenedMedia, open_media};
use crate::source::resolve;
use crate::warnings::report_substitutions;

/// The entries of each list that the text shows. JSON has all of them.
const SHOWN: usize = 10;

/// Copy files and directories out of a drive or an image.
///
/// # Errors
///
/// Returns an error if the source cannot be opened, if the target cannot be
/// written, or if an entry could not be copied completely.
pub(crate) fn handle_extract(
    args: &ExtractArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let source = resolve(&args.source, args.source_kind())?;
    let OpenedMedia {
        filesystem,
        substitutions,
    } = open_media(&args.media, &source)?;
    let paths: Vec<&str> = args.paths.iter().map(String::as_str).collect();
    let report = {
        let mut line = ByteProgress::new("copying");
        let mut report = |done, total| line.report(done, total);
        match &args.metadata {
            None => fsmnt::extract(filesystem.as_ref(), &paths, &args.to, &mut report)?,
            Some(file) => {
                let mut sidecar = Sidecar::create(file, filesystem.as_ref())?;
                let report = fsmnt::extract_with(
                    filesystem.as_ref(),
                    &paths,
                    &args.to,
                    &mut report,
                    &mut |entry| sidecar.add(entry),
                )?;
                sidecar.finish()?;
                report
            }
        }
    };
    finish(&args.source, &args.to, &report, output)?;
    if let Some(stats) = substitutions {
        report_substitutions(&stats);
    }
    Ok(())
}

/// Show what a copy has.
///
/// # Errors
///
/// Returns an error if an entry could not be copied completely.
pub(super) fn finish(
    source: &str,
    target: &Path,
    report: &ExtractReport,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    output.emit(&ExtractDocument::new(source, target, report));
    match report.failures.len() {
        0 => Ok(()),
        count => Err(format!("{count} entries are not in the copy, or not completely").into()),
    }
}

#[derive(Debug, Serialize)]
struct ExtractDocument {
    /// Wire-format version.
    schema: u32,
    /// Document kind.
    kind: &'static str,
    source: String,
    output: String,
    files: u64,
    directories: u64,
    size_bytes: u64,
    /// The symbolic links, which the copy does not have.
    links: Vec<Link>,
    /// The devices, pipes and sockets.
    special: Vec<String>,
    renamed: Vec<Renamed>,
    failures: Vec<Failure>,
}

/// A symbolic link.
#[derive(Debug, Serialize)]
struct Link {
    path: String,
    target: Option<String>,
}

/// An entry with another name in the copy.
#[derive(Debug, Serialize)]
struct Renamed {
    path: String,
    name: String,
}

/// An entry that is not in the copy, or not completely.
#[derive(Debug, Serialize)]
struct Failure {
    path: String,
    error: String,
}

impl ExtractDocument {
    fn new(source: &str, target: &Path, report: &ExtractReport) -> Self {
        Self {
            schema: SCHEMA,
            kind: "extract",
            source: source.to_string(),
            output: target.display().to_string(),
            files: report.files,
            directories: report.directories,
            size_bytes: report.bytes,
            links: report
                .links
                .iter()
                .map(|link| Link {
                    path: link.path.clone(),
                    target: link.target.clone(),
                })
                .collect(),
            special: report.special.clone(),
            renamed: report
                .renamed
                .iter()
                .map(|entry| Renamed {
                    path: entry.path.clone(),
                    name: entry.name.clone(),
                })
                .collect(),
            failures: report
                .failures
                .iter()
                .map(|failure| Failure {
                    path: failure.path.clone(),
                    error: failure.error.to_string(),
                })
                .collect(),
        }
    }
}

impl Report for ExtractDocument {
    const SHAPE: Shape = Shape::Document;

    fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{}: {} files and {} directories, {}",
            self.output,
            self.files,
            self.directories,
            format_size_precise(self.size_bytes)
        )?;
        write_list(
            out,
            "are symbolic links, which the copy does not have",
            self.links
                .iter()
                .map(|link| format!("{} -> {}", link.path, link.target.as_deref().unwrap_or("?"))),
        )?;
        write_list(
            out,
            "are devices, pipes or sockets, which have no content",
            self.special.iter().cloned(),
        )?;
        write_list(
            out,
            "have another name in the copy",
            self.renamed
                .iter()
                .map(|entry| format!("{} -> {}", entry.path, entry.name)),
        )?;
        write_list(
            out,
            "could not be copied completely",
            self.failures
                .iter()
                .map(|failure| format!("{}: {}", failure.path, failure.error)),
        )
    }
}

/// Writes the start of a list, and the number of the others.
fn write_list(
    out: &mut dyn Write,
    what: &str,
    lines: impl ExactSizeIterator<Item = String>,
) -> io::Result<()> {
    let count = lines.len();
    if count == 0 {
        return Ok(());
    }
    writeln!(out, "{count} entries {what}:")?;
    for line in lines.take(SHOWN) {
        // A name from an image must not send commands to the terminal.
        writeln!(out, "  {}", line.escape_debug())?;
    }
    if count > SHOWN {
        writeln!(
            out,
            "  and {} more; `--json` has all of them",
            count - SHOWN
        )?;
    }
    Ok(())
}
