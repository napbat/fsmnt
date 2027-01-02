//! Copies files and directories out of a filesystem, without a mount.

mod name;

use std::collections::HashMap;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use nostdio::Progress;

use crate::filter::filter_entries;
use crate::time::checked_system_time;
use crate::tree::{DirectoryPlaces, MAX_DEPTH};
use crate::{
    DeletedFile, FsError, FsMetadata, OpenedFile, OpenedTarget, TargetFilesystem, normalize_path,
};

/// The bytes of one read.
const BLOCK: usize = 1024 * 1024;
/// The number of names that are tried for entries with one name.
const MAX_SAME_NAME: u32 = 1000;

/// What [`extract`] copied.
#[derive(Debug, Default)]
pub struct ExtractReport {
    /// The number of files.
    pub files: u64,
    /// The number of directories.
    pub directories: u64,
    /// The number of content bytes.
    pub bytes: u64,
    /// The symbolic links. The copy does not have them, because a link could
    /// lead out of the target directory.
    pub links: Vec<SkippedLink>,
    /// The devices, pipes and sockets. They have no content to copy.
    pub special: Vec<String>,
    /// The entries that have another name in the copy.
    pub renamed: Vec<RenamedEntry>,
    /// The entries that are not in the copy, or not with their whole content.
    pub failures: Vec<ExtractFailure>,
}

/// A symbolic link that is not in the copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SkippedLink {
    /// The path in the filesystem.
    pub path: String,
    /// Where the link leads. It is `None` if the filesystem cannot tell.
    pub target: Option<String>,
}

/// An entry whose name the host cannot have, or has already.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenamedEntry {
    /// The path in the filesystem.
    pub path: String,
    /// The name in the copy.
    pub name: String,
}

/// An entry that could not be copied.
#[derive(Debug)]
pub struct ExtractFailure {
    /// The path in the filesystem.
    pub path: String,
    /// The reason.
    pub error: FsError,
}

/// An entry that [`extract_with`] is done with.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ExtractedEntry<'a> {
    /// The path in the filesystem. It is empty for the root.
    pub path: &'a str,
    /// The file or the directory on the host, or `None` for a link and a special file, which
    /// the copy does not have.
    pub target: Option<&'a Path>,
    /// The metadata in the filesystem.
    pub metadata: &'a FsMetadata,
}

/// The function that gets each entry of a copy.
type EntryVisitor<'v> = dyn FnMut(&ExtractedEntry<'_>) -> io::Result<()> + 'v;

/// Why [`extract`] stopped. Damage in the filesystem does not stop it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExtractError {
    /// The target has files already, and the copy never replaces a file.
    #[error("{} is not an empty directory", .0.display())]
    NotEmpty(PathBuf),
    /// The host does not take the copy, for example because its disk is full.
    #[error("cannot write {}: {source}", path.display())]
    Write {
        /// The file or the directory on the host.
        path: PathBuf,
        /// The error of the host.
        source: io::Error,
    },
    /// The function of [`extract_with`] failed.
    #[error("cannot store the metadata: {0}")]
    Visitor(#[source] io::Error),
    /// The caller cancelled the copy through its progress function.
    #[error("the copy was cancelled")]
    Cancelled,
}

/// Copies `paths` with all their content to the directory `target`.
///
/// Without a path, this copies the whole volume. `target` must be empty, or must
/// not exist. Each path goes there under its last name.
///
/// The content does not need to be trusted. Each name becomes one plain name of
/// the host, so nothing gets outside `target`. A name that the host cannot have,
/// such as `a:b` or `NUL` on Windows, gets `%` and a number in the place of the
/// character. Of two names that are the same to the host, the second gets a
/// number. [`ExtractReport::renamed`] has both kinds.
///
/// A file that cannot be read keeps the bytes before the damage, and is in
/// [`ExtractReport::failures`]. A file keeps its times of access and change. It
/// does not keep its owner, its rights, its attributes and its streams. [`extract_with`]
/// lets the caller store them.
///
/// `progress` gets the number of bytes that are done, without a total. It
/// returns `false` to cancel.
///
/// # Errors
///
/// Returns an error if `target` has content or cannot be written, or if
/// `progress` cancels.
pub fn extract(
    filesystem: &dyn TargetFilesystem,
    paths: &[&str],
    target: &Path,
    progress: &mut dyn Progress,
) -> Result<ExtractReport, ExtractError> {
    extract_with(filesystem, paths, target, progress, &mut |_| Ok(()))
}

/// Copies as [`extract`] does, and calls `visit` with each entry after its copy.
///
/// The host cannot store all that a filesystem knows about a file. `visit` can ask the
/// filesystem for it, and store it somewhere else. A file whose content has damage also goes to
/// `visit`. An entry that is not in the copy at all does not, apart from links and special
/// files.
///
/// # Errors
///
/// As [`extract`], and [`ExtractError::Visitor`] if `visit` fails.
pub fn extract_with(
    filesystem: &dyn TargetFilesystem,
    paths: &[&str],
    target: &Path,
    progress: &mut dyn Progress,
    visit: &mut EntryVisitor<'_>,
) -> Result<ExtractReport, ExtractError> {
    let target = empty_directory(target)?;
    let mut copy = Extraction {
        progress,
        visit,
        report: ExtractReport::default(),
        waiting: Vec::new(),
        buffer: vec![0; BLOCK],
    };
    if paths.is_empty() {
        copy.waiting.push(Directory::root(&target));
    }
    for path in paths {
        let path = normalize_path(path);
        let path = path.trim_end_matches('/');
        if path.is_empty() {
            copy.waiting.push(Directory::root(&target));
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        match filesystem.metadata(path) {
            Ok(metadata) => copy.add(filesystem, path, name, &metadata, &target, 1)?,
            Err(error) => copy.fail(path, error),
        }
    }
    let mut places = DirectoryPlaces::new(filesystem, paths.len().max(1));
    while let Some(directory) = copy.waiting.pop() {
        if directory.path.is_empty() {
            match filesystem.metadata("") {
                Ok(metadata) => copy.visit("", Some(&directory.target), &metadata)?,
                Err(error) => copy.fail("", error),
            }
        }
        let entries = match filesystem.read_dir(&directory.path) {
            Ok(entries) => entries,
            Err(error) => {
                copy.fail(&directory.path, error);
                continue;
            }
        };
        let visible = match filter_entries(&entries) {
            Ok(visible) => visible,
            Err(error) => {
                copy.fail(&directory.path, error);
                continue;
            }
        };
        for entry in visible {
            let path = if directory.path.is_empty() {
                entry.name.clone()
            } else {
                format!("{}/{}", directory.path, entry.name)
            };
            // Damaged directories can hold each other.
            if entry.metadata.is_dir {
                let problem = match places.enter(entry.file_id) {
                    Ok(true) => None,
                    Ok(false) => Some(FsError::damaged("another directory holds it too")),
                    Err(error) => Some(error.into()),
                };
                if let Some(problem) = problem {
                    copy.fail(&path, problem);
                    continue;
                }
            }
            copy.add(
                filesystem,
                &path,
                &entry.name,
                &entry.metadata,
                &directory.target,
                directory.depth + 1,
            )?;
        }
    }
    Ok(copy.report)
}

/// Copies the content of deleted files to the directory `target`.
///
/// The files come from
/// [`TargetFilesystem::deleted_files`]. Each one gets its old path below
/// `target`. A deleted directory has no content of its own, so only the
/// directories of the files appear.
///
/// The names are as safe as in [`extract`], and `target` and `progress` work as
/// they do there. [`ExtractReport::directories`] counts the directories that
/// this makes.
///
/// # Errors
///
/// Returns an error if `target` has content or cannot be written, or if
/// `progress` cancels.
pub fn recover<'f>(
    filesystem: &dyn TargetFilesystem,
    files: impl IntoIterator<Item = &'f DeletedFile>,
    target: &Path,
    progress: &mut dyn Progress,
) -> Result<ExtractReport, ExtractError> {
    let target = empty_directory(target)?;
    let mut copy = Extraction {
        progress,
        visit: &mut |_| Ok(()),
        report: ExtractReport::default(),
        waiting: Vec::new(),
        buffer: vec![0; BLOCK],
    };
    let mut directories = HashMap::new();
    for file in files.into_iter().filter(|file| !file.is_dir) {
        let opened = match filesystem.open_deleted(file) {
            Ok(opened) => opened,
            Err(error) => {
                copy.fail(&file.path, error);
                continue;
            }
        };
        let (directory, name) = file.path.rsplit_once('/').unwrap_or(("", &file.path));
        let created = copy
            .directory(directory, &target, &mut directories)
            .and_then(|parent| copy.create_file(&file.path, name, &parent));
        match created {
            Ok((target, created)) => {
                copy.copy_file(filesystem, &opened, &file.metadata(), &target, created)?;
            }
            Err(error) => copy.fail(&file.path, error.into()),
        }
    }
    Ok(copy.report)
}

/// Makes the directory if there is none, and returns its absolute path.
fn empty_directory(path: &Path) -> Result<PathBuf, ExtractError> {
    let failed = |source| ExtractError::Write {
        path: path.to_owned(),
        source,
    };
    fs::create_dir_all(path).map_err(failed)?;
    if fs::read_dir(path).map_err(failed)?.next().is_some() {
        return Err(ExtractError::NotEmpty(path.to_owned()));
    }
    // On Windows, this form of a path can have more than 260 characters.
    fs::canonicalize(path).map_err(failed)
}

/// A directory whose content is not copied yet.
struct Directory {
    path: String,
    target: PathBuf,
    depth: usize,
}

impl Directory {
    fn root(target: &Path) -> Self {
        Self {
            path: String::new(),
            target: target.to_owned(),
            depth: 0,
        }
    }
}

struct Extraction<'p> {
    progress: &'p mut dyn Progress,
    visit: &'p mut EntryVisitor<'p>,
    report: ExtractReport,
    waiting: Vec<Directory>,
    buffer: Vec<u8>,
}

impl Extraction<'_> {
    fn visit(
        &mut self,
        path: &str,
        target: Option<&Path>,
        metadata: &FsMetadata,
    ) -> Result<(), ExtractError> {
        let entry = ExtractedEntry {
            path,
            target,
            metadata,
        };
        (self.visit)(&entry).map_err(ExtractError::Visitor)
    }

    fn fail(&mut self, path: &str, error: FsError) {
        self.report.failures.push(ExtractFailure {
            path: path.to_owned(),
            error,
        });
    }

    /// Copies a file, or makes a directory and lets its content wait.
    fn add(
        &mut self,
        filesystem: &dyn TargetFilesystem,
        path: &str,
        name: &str,
        metadata: &FsMetadata,
        parent: &Path,
        depth: usize,
    ) -> Result<(), ExtractError> {
        // Damaged directories can hold each other.
        if depth > MAX_DEPTH {
            self.fail(path, FsError::damaged("too many directories in each other"));
            return Ok(());
        }
        if metadata.is_symlink {
            let target = filesystem.read_link(path).ok();
            self.report.links.push(SkippedLink {
                path: path.to_owned(),
                target: target.map(|target| String::from_utf8_lossy(&target).into_owned()),
            });
            return self.visit(path, None, metadata);
        }
        if metadata.is_dir {
            match self.create(path, name, parent, |target| fs::create_dir(target)) {
                Ok((target, ())) => {
                    self.report.directories += 1;
                    self.visit(path, Some(&target), metadata)?;
                    self.waiting.push(Directory {
                        path: path.to_owned(),
                        target,
                        depth,
                    });
                }
                Err(error) => self.fail(path, error.into()),
            }
            return Ok(());
        }
        // An entry that does not open gets no empty file.
        let opened = match filesystem.open(path).and_then(OpenedTarget::into_file) {
            Ok(opened) => opened,
            Err(FsError::NotAFile(_)) => {
                self.report.special.push(path.to_owned());
                return self.visit(path, None, metadata);
            }
            Err(error) => {
                self.fail(path, error);
                return Ok(());
            }
        };
        match self.create_file(path, name, parent) {
            Ok((target, file)) => {
                self.copy_file(filesystem, &opened, metadata, &target, file)?;
                self.visit(path, Some(&target), metadata)
            }
            Err(error) => {
                self.fail(path, error.into());
                Ok(())
            }
        }
    }

    /// Returns the directory of the host for `path`, and makes it if needed.
    fn directory(
        &mut self,
        path: &str,
        root: &Path,
        made: &mut HashMap<String, PathBuf>,
    ) -> io::Result<PathBuf> {
        let mut target = root.to_owned();
        let ends = path
            .match_indices('/')
            .map(|(end, _)| end)
            .chain([path.len()]);
        let mut start = 0;
        for end in ends {
            let (whole, name) = (&path[..end], &path[start..end]);
            start = end + 1;
            if name.is_empty() {
                continue;
            }
            if let Some(known) = made.get(whole) {
                target.clone_from(known);
                continue;
            }
            let (created, ()) =
                self.create(whole, name, &target, |target| fs::create_dir(target))?;
            self.report.directories += 1;
            made.insert(whole.to_owned(), created.clone());
            target = created;
        }
        Ok(target)
    }

    fn create_file(
        &mut self,
        path: &str,
        name: &str,
        parent: &Path,
    ) -> io::Result<(PathBuf, File)> {
        self.create(path, name, parent, |target| {
            OpenOptions::new().write(true).create_new(true).open(target)
        })
    }

    /// Finds a name that the host accepts and that is free.
    fn create<T>(
        &mut self,
        path: &str,
        name: &str,
        parent: &Path,
        create: impl Fn(&Path) -> io::Result<T>,
    ) -> io::Result<(PathBuf, T)> {
        let host_name = name::host_name(name, cfg!(windows));
        let mut number = 1;
        loop {
            let candidate = match number {
                1 => host_name.to_string(),
                _ => format!("{host_name} ({number})"),
            };
            let target = parent.join(&candidate);
            match create(&target) {
                // Windows denies the access to a file if a directory has its name.
                Err(_) if number < MAX_SAME_NAME && target.symlink_metadata().is_ok() => {
                    number += 1;
                }
                Err(error) => return Err(error),
                Ok(created) => {
                    if candidate != name {
                        self.report.renamed.push(RenamedEntry {
                            path: path.to_owned(),
                            name: candidate,
                        });
                    }
                    return Ok((target, created));
                }
            }
        }
    }

    fn copy_file(
        &mut self,
        filesystem: &dyn TargetFilesystem,
        opened: &OpenedFile,
        metadata: &FsMetadata,
        target: &Path,
        mut file: File,
    ) -> Result<(), ExtractError> {
        self.report.files += 1;
        let mut position = 0;
        loop {
            if !self.progress.report(self.report.bytes, 0) {
                return Err(ExtractError::Cancelled);
            }
            let count = match filesystem.read_open_file(opened, position, &mut self.buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) => {
                    self.fail(opened.path(), error);
                    break;
                }
            };
            file.write_all(&self.buffer[..count])
                .map_err(|source| ExtractError::Write {
                    path: target.to_owned(),
                    source,
                })?;
            let count = u64::try_from(count).expect("a buffer length fits u64");
            position += count;
            self.report.bytes += count;
        }
        let mut times = FileTimes::new();
        if let Some(time) = metadata.modified.and_then(checked_system_time) {
            times = times.set_modified(time);
        }
        if let Some(time) = metadata.accessed.and_then(checked_system_time) {
            times = times.set_accessed(time);
        }
        // The content is complete. A host without such a time is no reason to fail.
        let _ = file.set_times(times);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
