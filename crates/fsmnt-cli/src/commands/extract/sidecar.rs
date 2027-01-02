//! The file of `extract --metadata`: what a copy on this computer cannot have.
//!
//! It has one line of JSON for each entry. Nothing of it is in the directory of the copy, so
//! the copy has only files of the image. A short value is in the line. A longer one, such as a
//! named stream, is a file in the directory `FILE.data`, whose name is a number. So a name
//! from the image never becomes a name on this computer.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use fsmnt::{ExtractedEntry, FsError, TargetFilesystem};
use serde::Serialize;

use crate::commands::details::{self, Facts};
use crate::output::SCHEMA;

/// The longest value in a line.
const MAX_INLINE: usize = 1024;
/// The bytes of one read.
const BLOCK: usize = 256 * 1024;

pub(super) struct Sidecar<'f> {
    filesystem: &'f dyn TargetFilesystem,
    lines: BufWriter<File>,
    data: PathBuf,
    /// The number of files in `data`.
    files: u64,
    buffer: Vec<u8>,
}

/// An entry, as a line of JSON.
#[derive(Serialize)]
struct Line<'a> {
    /// Wire-format version.
    schema: u32,
    /// Event name.
    event: &'static str,
    /// Path in the filesystem. It is empty for the root.
    path: &'a str,
    /// Path of the copy, or `null` if the copy does not have the entry.
    copy: Option<String>,
    size_bytes: u64,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    readonly: bool,
    hidden: bool,
    system: bool,
    #[serde(flatten)]
    facts: Facts,
    /// Where a symbolic link leads.
    link_target: Option<Value>,
    attributes: Vec<Named>,
    streams: Vec<Named>,
    /// The security descriptor of Windows, in its self-relative form.
    security: Option<Value>,
    /// What could not be read.
    errors: Vec<String>,
}

/// An extended attribute or a named stream.
#[derive(Serialize)]
struct Named {
    name: String,
    /// The bytes of a name that is not UTF-8, in hexadecimal digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    name_hex: Option<String>,
    #[serde(flatten)]
    value: Value,
}

/// A value: its text, its bytes or the file that has them.
#[derive(Serialize)]
struct Value {
    size_bytes: u64,
    /// The value, if it is text that a person can read.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    /// The bytes of another value, in hexadecimal digits.
    #[serde(skip_serializing_if = "Option::is_none")]
    hex: Option<String>,
    /// The file with the value, in the directory beside this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
}

impl Value {
    fn inline(bytes: &[u8]) -> Self {
        let text = str::from_utf8(bytes)
            .ok()
            .filter(|text| !text.contains(char::is_control));
        Self {
            size_bytes: bytes.len() as u64,
            text: text.map(str::to_owned),
            hex: text.is_none().then(|| hex(bytes)),
            file: None,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").expect("a string takes each character");
        text
    })
}

/// Why a value is not in the sidecar.
enum Failure {
    /// The filesystem did not give it.
    Source(FsError),
    /// This computer did not take it, so the command stops.
    Target(io::Error),
}

impl From<FsError> for Failure {
    fn from(error: FsError) -> Self {
        Self::Source(error)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Target(error)
    }
}

/// Collects the parts of a line that can fail alone.
struct Parts {
    facts: Facts,
    errors: Vec<String>,
}

impl Parts {
    /// Returns the value of a part, or notes why there is none.
    fn take<T: Default>(&mut self, name: &'static str, part: Result<T, Failure>) -> io::Result<T> {
        match part {
            Ok(part) => Ok(part),
            Err(Failure::Target(error)) => Err(error),
            Err(Failure::Source(FsError::Unsupported(_))) => {
                self.facts.add_unknown(name);
                Ok(T::default())
            }
            Err(Failure::Source(error)) => {
                self.errors.push(format!("{name}: {error}"));
                Ok(T::default())
            }
        }
    }
}

impl<'f> Sidecar<'f> {
    /// Makes the file, which must not exist.
    pub(super) fn create(path: &Path, filesystem: &'f dyn TargetFilesystem) -> io::Result<Self> {
        let mut data = path.as_os_str().to_owned();
        data.push(".data");
        let data = PathBuf::from(data);
        let in_use = |path: &Path| {
            let message = format!("{} already exists", path.display());
            io::Error::new(io::ErrorKind::AlreadyExists, message)
        };
        if data.symlink_metadata().is_ok() {
            return Err(in_use(&data));
        }
        let file = File::create_new(path).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => in_use(path),
            kind => io::Error::new(kind, format!("{}: {error}", path.display())),
        })?;
        Ok(Self {
            filesystem,
            lines: BufWriter::new(file),
            data,
            files: 0,
            buffer: vec![0; BLOCK],
        })
    }

    /// Writes the line of an entry.
    pub(super) fn add(&mut self, entry: &ExtractedEntry<'_>) -> io::Result<()> {
        let path = entry.path;
        let mut parts = Parts {
            facts: Facts::default(),
            errors: Vec::new(),
        };
        match details::read(self.filesystem, path) {
            Ok(details) => parts.facts = Facts::of(&details),
            Err(error) => parts.errors.push(format!("details: {error}")),
        }
        let metadata = entry.metadata;
        let link_target = if metadata.is_symlink {
            let target = self.filesystem.read_link(path);
            let target = target.map(|target| Some(Value::inline(&target)));
            parts.take("link_target", target.map_err(Failure::from))?
        } else {
            None
        };
        let attributes = self.attributes(path);
        let attributes = parts.take("attributes", attributes)?;
        let streams = self.streams(path);
        let streams = parts.take("streams", streams)?;
        let security = self.security(path);
        let security = parts.take("security", security)?;
        let line = Line {
            schema: SCHEMA,
            event: "metadata",
            path,
            copy: entry.target.map(|target| target.display().to_string()),
            size_bytes: metadata.size,
            created: metadata.created.map(|time| time.to_rfc3339()),
            modified: metadata.modified.map(|time| time.to_rfc3339()),
            accessed: metadata.accessed.map(|time| time.to_rfc3339()),
            readonly: metadata.readonly,
            hidden: metadata.hidden,
            system: metadata.system,
            facts: parts.facts,
            link_target,
            attributes,
            streams,
            security,
            errors: parts.errors,
        };
        serde_json::to_writer(&mut self.lines, &line)?;
        self.lines.write_all(b"\n")
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        self.lines.flush()
    }

    fn attributes(&mut self, path: &str) -> Result<Vec<Named>, Failure> {
        let filesystem = self.filesystem;
        let mut found = Vec::new();
        filesystem.list_attributes(path.into(), &mut |attribute| {
            found.push(attribute.name.to_vec());
            ControlFlow::Continue(())
        })?;
        let mut attributes = Vec::new();
        for name in found {
            let value = self.store(|offset, buffer| {
                let count = filesystem.read_attribute(path.into(), &name, offset, buffer)?;
                Ok(count.unwrap_or(0))
            })?;
            let is_text = str::from_utf8(&name).is_ok();
            attributes.push(Named {
                name_hex: (!is_text).then(|| hex(&name)),
                name: String::from_utf8_lossy(&name).into_owned(),
                value,
            });
        }
        Ok(attributes)
    }

    fn streams(&mut self, path: &str) -> Result<Vec<Named>, Failure> {
        let filesystem = self.filesystem;
        let mut found = Vec::new();
        filesystem.list_streams(path.into(), &mut |stream| {
            found.push(stream.name.to_owned());
            ControlFlow::Continue(())
        })?;
        let mut streams = Vec::new();
        for name in found {
            let stream = filesystem.open_stream(path.into(), &name)?;
            let value =
                self.store(|offset, buffer| filesystem.read_open_file(&stream, offset, buffer))?;
            streams.push(Named {
                name,
                name_hex: None,
                value,
            });
        }
        Ok(streams)
    }

    fn security(&mut self, path: &str) -> Result<Option<Value>, Failure> {
        let Some(descriptor) = self.filesystem.security_descriptor(path.into())? else {
            return Ok(None);
        };
        let value = self.store(|offset, buffer| {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let rest = descriptor.get(start..).unwrap_or_default();
            let count = rest.len().min(buffer.len());
            buffer[..count].copy_from_slice(&rest[..count]);
            Ok(count)
        })?;
        Ok(Some(value))
    }

    /// Reads a value, and puts a long one into a file.
    fn store(
        &mut self,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, FsError>,
    ) -> Result<Value, Failure> {
        let mut filled = 0;
        while filled <= MAX_INLINE {
            match read(filled as u64, &mut self.buffer[filled..])? {
                0 => return Ok(Value::inline(&self.buffer[..filled])),
                count => filled += count,
            }
        }
        if self.files == 0 {
            fs::create_dir(&self.data)?;
        }
        self.files += 1;
        let name = self.files.to_string();
        let mut file = File::create_new(self.data.join(&name))?;
        let mut size = 0;
        while filled != 0 {
            file.write_all(&self.buffer[..filled])?;
            size += filled as u64;
            filled = read(size, &mut self.buffer)?;
        }
        Ok(Value {
            size_bytes: size,
            text: None,
            hex: None,
            file: Some(name),
        })
    }
}
