//! Finds the parent files of a differencing disk.

use std::path::{Path, PathBuf};

use fsmnt_hostfile::HostFile;
use tracing::debug;

use crate::layer::CHAIN_LIMIT;
use crate::lock;
use crate::vhd::footer::vhd_time;
use crate::{
    ImageError, ImageLayer, ImageOpenError, ParentPath, ParentPathKind, ParentSearchError,
    VirtualDisk,
};

/// The seconds by which the time of a copied file can differ. FAT stores only even
/// seconds.
const TIME_TOLERANCE: u32 = 2;

/// A differencing disk whose parent the search looks for.
struct Child<L> {
    path: PathBuf,
    layer: L,
    candidates: std::vec::IntoIter<PathBuf>,
    /// The candidate that the search opens now.
    current: PathBuf,
    tried: Vec<ImageOpenError>,
}

/// Opens the files that `layer` from the file at `path` builds on.
pub(crate) fn open<L: ImageLayer>(
    path: &Path,
    layer: L,
    open_layer: fn(HostFile) -> Result<L, ImageError>,
) -> Result<VirtualDisk<L>, ImageError> {
    // The last child is the deepest one. The files state the length of the chain,
    // so the search uses no recursion.
    let mut children = Vec::new();
    let mut outcome = visit(path, || Ok(layer), &mut children).transpose();
    loop {
        let Some(child) = children.last_mut() else {
            return outcome.expect("without a child, the first file gave a result");
        };
        match outcome {
            Some(Ok(parent)) => match check_parent(child, parent.layer()) {
                Ok(()) => {
                    debug!(
                        path = %child.current.display(),
                        format = %L::FORMAT,
                        "resolved the parent of a differencing disk"
                    );
                    let child = children.pop().expect("the last child is there");
                    outcome = Some(VirtualDisk::with_parent(child.layer, parent));
                    continue;
                }
                Err(error) => child.reject(error),
            },
            Some(Err(error)) => child.reject(error),
            None => {}
        }
        outcome = if let Some(path) = child.candidates.next() {
            child.current.clone_from(&path);
            let open = || {
                let file = HostFile::open(&path)?;
                lock::wait_for_writer(file.file())?;
                open_layer(file)
            };
            visit(&path, open, &mut children).transpose()
        } else {
            let tried = std::mem::take(&mut child.tried);
            children.pop();
            Some(Err(ParentSearchError { tried }.into()))
        };
    }
}

/// Checks that the current candidate of `child` is its parent, with the old content.
fn check_parent<L: ImageLayer>(child: &Child<L>, parent: &L) -> Result<(), ImageError> {
    if !child.layer.accepts_parent(parent) {
        return Err(ImageError::ParentMismatch);
    }
    let Some(stated) = child.layer.parent_modified() else {
        return Ok(());
    };
    let found = modified(&child.current)?;
    if stated.abs_diff(found) > TIME_TOLERANCE {
        return Err(ImageError::ParentChanged);
    }
    Ok(())
}

/// Returns when a file changed the last time, as a VHD states it.
pub(crate) fn modified(path: &Path) -> Result<u32, ImageError> {
    Ok(vhd_time(std::fs::metadata(path)?.modified()?))
}

impl<L> Child<L> {
    fn reject(&mut self, error: ImageError) {
        let path = std::mem::take(&mut self.current);
        self.tried.push(ImageOpenError::new(path, error));
    }
}

/// Opens one file. Returns the disk, or adds a child and returns `None`.
fn visit<L: ImageLayer>(
    path: &Path,
    open: impl FnOnce() -> Result<L, ImageError>,
    children: &mut Vec<Child<L>>,
) -> Result<Option<VirtualDisk<L>>, ImageError> {
    let path = std::fs::canonicalize(path)?;
    if children.iter().any(|child| child.path == path) {
        return Err(ImageError::ParentCycle(path));
    }
    if children.len() >= CHAIN_LIMIT {
        return Err(ImageError::ParentChainTooDeep);
    }
    let layer = open()?;
    let Some(paths) = layer.parent_paths() else {
        return VirtualDisk::new(layer).map(Some);
    };
    children.push(Child {
        candidates: candidates(&path, paths).into_iter(),
        path,
        layer,
        current: PathBuf::new(),
        tried: Vec::new(),
    });
    Ok(None)
}

/// Returns how the differencing image `child` can name its parent. The paths have the
/// form of Windows, because other programs expect that.
pub(crate) fn paths_to(child: &Path, parent: &Path) -> Result<Vec<ParentPath>, ImageError> {
    let directory = child.parent().filter(|path| !path.as_os_str().is_empty());
    let directory = std::fs::canonicalize(directory.unwrap_or(Path::new(".")))?;
    let parent = std::fs::canonicalize(parent)?;
    let mut paths = Vec::new();
    if let Some(value) = relative_path(&directory, &parent) {
        paths.push(ParentPath {
            kind: ParentPathKind::Relative,
            value,
        });
    }
    let value = parent.to_string_lossy();
    paths.push(ParentPath {
        kind: ParentPathKind::Absolute,
        value: value.strip_prefix(r"\\?\").unwrap_or(&value).to_string(),
    });
    Ok(paths)
}

/// Returns the way from `directory` to `file`, if both are on one drive.
fn relative_path(directory: &Path, file: &Path) -> Option<String> {
    let common = directory
        .components()
        .zip(file.components())
        .take_while(|(one, other)| one == other)
        .count();
    if common == 0 {
        return None;
    }
    let up = directory.components().skip(common).map(|_| "..".into());
    let mut names: Vec<_> = up.collect();
    if names.is_empty() {
        names.push(".".into());
    }
    let down = file.components().skip(common);
    names.extend(down.map(|name| name.as_os_str().to_string_lossy()));
    Some(names.join("\\"))
}

/// Returns the files that can be the parent of `child`.
///
/// Somebody can have moved both files, so each name also counts in the directory
/// of the child.
fn candidates(child: &Path, paths: &[ParentPath]) -> Vec<PathBuf> {
    let directory = child.parent().unwrap_or(Path::new("."));
    let mut candidates = Vec::new();
    let mut add = |path| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };
    for path in paths {
        let stated = host_path(&path.value);
        add(match path.kind {
            ParentPathKind::Relative => directory.join(stated),
            ParentPathKind::Volume | ParentPathKind::Absolute => stated,
        });
        if let Some(name) = file_name(&path.value) {
            add(directory.join(name));
        }
    }
    candidates
}

fn host_path(value: &str) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(value)
    } else {
        PathBuf::from(value.replace('\\', "/"))
    }
}

fn file_name(value: &str) -> Option<&str> {
    value
        .rsplit(['\\', '/'])
        .find(|component| !matches!(*component, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_also_counts_in_the_directory_of_the_child() {
        let paths = [
            (ParentPathKind::Relative, r"..\base\parent.vhdx"),
            (ParentPathKind::Absolute, r"C:\old\parent.vhdx"),
        ]
        .map(|(kind, value)| ParentPath {
            kind,
            value: value.to_string(),
        });
        let found = candidates(Path::new("images/child.avhdx"), &paths);
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(found[0], Path::new("images").join("../base/parent.vhdx"));
        assert_eq!(found[1], Path::new("images/parent.vhdx"));
    }

    #[test]
    fn a_child_names_its_parent_relative_to_its_directory() {
        let path = |parts: &[&str]| {
            let root = if cfg!(windows) { r"C:\" } else { "/" };
            let mut path = PathBuf::from(root);
            path.extend(parts);
            path
        };
        for (directory, file, expected) in [
            (path(&["a"]), path(&["a", "p.vhd"]), r".\p.vhd"),
            (path(&["a", "b"]), path(&["a", "c", "p.vhd"]), r"..\c\p.vhd"),
        ] {
            let found = relative_path(&directory, &file);
            assert_eq!(found.as_deref(), Some(expected));
        }
    }
}
