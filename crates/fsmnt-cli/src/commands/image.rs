//! The `image` command: a copy of a whole disk or of a partition.

use std::io::{self, Write};

use serde::Serialize;

use crate::args::ImageArgs;
use crate::output::{Output, Report, SCHEMA, Shape};
use crate::size::format_size_precise;

/// The bad areas that the table shows. JSON has all of them.
const SHOWN_AREAS: usize = 10;

/// What the copy is, for a record of evidence.
#[derive(Debug, Serialize)]
struct ImageDocument {
    /// Wire-format version.
    schema: u32,
    /// Document kind.
    kind: &'static str,
    source: String,
    partition: Option<usize>,
    output: String,
    format: String,
    size_bytes: u64,
    /// Of the media, and not of the container around it.
    sha256: String,
    /// Whether the new image was read again and has the same SHA-256.
    verified: Option<bool>,
    unreadable_bytes: u64,
    unreadable: Vec<Area>,
}

/// A part that the source could not read.
#[derive(Debug, Serialize)]
struct Area {
    offset: u64,
    size_bytes: u64,
}

/// Copy a source to a new image.
///
/// # Errors
///
/// Returns an error if the source cannot be opened, if the image cannot be made
/// or written, or if the verification finds other bytes.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) fn handle_image(
    args: &ImageArgs,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::io::{Seek as _, SeekFrom};

    use fsmnt::{ImageFormat, ImageReader, ImageWriter, copy_media};
    use tracing::warn;

    use crate::progress::ByteProgress;
    use crate::source::{SourceKind, resolve};

    let disk = resolve(&args.source, SourceKind::Auto)?.disk()?;
    let sector_size = disk.sector_size()?;
    let mut source = match args.partition {
        None => disk.reader()?,
        Some(index) => {
            let partitions = disk.partitions()?;
            let partition = partitions.get(index).ok_or_else(|| {
                format!("{disk} has no partition {index}; list them with `fsmnt partitions`")
            })?;
            if partition.layout().missing_bytes > 0 {
                warn!(
                    "the source ends inside the partition; the copy has only the bytes that exist"
                );
            }
            partition.reader()?
        }
    };
    let length = source.seek(SeekFrom::End(0))?;
    let is_vhd = args
        .output
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("vhd"));
    let format = if is_vhd {
        ImageFormat::Vhd
    } else {
        ImageFormat::Raw
    };
    let mut target = ImageWriter::create(&args.output, format, length)?;
    let report = {
        let mut line = ByteProgress::new("copying");
        copy_media(
            source.as_mut(),
            length,
            sector_size,
            &mut target,
            true,
            &mut |done, total| line.report(done, total),
        )?
    };
    target.finish()?;

    let verified = if args.verify {
        let mut line = ByteProgress::new("verifying");
        let again = copy_media(
            &mut ImageReader::open(&args.output)?,
            length,
            sector_size,
            &mut Nowhere,
            false,
            &mut |done, total| line.report(done, total),
        )?;
        Some(again.unreadable.is_empty() && again.sha256 == report.sha256)
    } else {
        None
    };

    output.emit(&ImageDocument {
        schema: SCHEMA,
        kind: "image",
        source: args.source.clone(),
        partition: args.partition,
        output: args.output.display().to_string(),
        format: format.to_string(),
        size_bytes: report.length,
        sha256: hex(&report.sha256),
        verified,
        unreadable_bytes: report.unreadable_bytes(),
        unreadable: report
            .unreadable
            .iter()
            .map(|range| Area {
                offset: range.start,
                size_bytes: range.end - range.start,
            })
            .collect(),
    });
    if verified == Some(false) {
        return Err(format!(
            "{} does not have the bytes that were copied",
            args.output.display()
        )
        .into());
    }
    Ok(())
}

/// Drives and images need a supported system.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn handle_image(
    _args: &ImageArgs,
    _output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Err(crate::source::NO_DRIVE_SUPPORT.into())
}

/// Takes bytes and forgets them, so that only their hash stays.
struct Nowhere;

impl Write for Nowhere {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl io::Seek for Nowhere {
    fn seek(&mut self, _position: io::SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("a string takes each character");
        text
    })
}

impl Report for ImageDocument {
    const SHAPE: Shape = Shape::Document;

    fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} ({}), {}",
            self.output,
            self.format,
            format_size_precise(self.size_bytes)
        )?;
        writeln!(out, "SHA-256  {}", self.sha256)?;
        if let Some(verified) = self.verified {
            let result = if verified {
                "the same bytes"
            } else {
                "DIFFERENT BYTES"
            };
            writeln!(out, "Verified {result}")?;
        }
        if self.unreadable.is_empty() {
            return Ok(());
        }
        writeln!(
            out,
            "{} could not be read and are zeros in the copy:",
            format_size_precise(self.unreadable_bytes)
        )?;
        for area in self.unreadable.iter().take(SHOWN_AREAS) {
            writeln!(out, "  {} bytes at offset {}", area.size_bytes, area.offset)?;
        }
        if self.unreadable.len() > SHOWN_AREAS {
            writeln!(
                out,
                "  and {} more; `--json` has all of them",
                self.unreadable.len() - SHOWN_AREAS
            )?;
        }
        Ok(())
    }
}
