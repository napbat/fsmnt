//! Finds the parent files of a differencing disk.

use std::path::{Path, PathBuf};

use fsmnt_hostfile::HostFile;
use tracing::debug;

use crate::layer::CHAIN_LIMIT;
use crate::{
    ImageError, ImageLayer, ImageOpenError, ParentPath, ParentPathKind, ParentSearchError,
    VirtualDisk,
};

/// A differencing disk whose parent the search looks for.
struct Child<L> {
    path: PathBuf,
    layer: L,
    candidates: std::vec::IntoIter<PathBuf>,
    /// The candidate that the search opens now.
    current: PathBuf,
    tried: Vec<ImageOpenError>,
}

/// Opens the layer in `file`, and the files that it builds on.
pub(crate) fn open<L: ImageLayer>(
    path: &Path,
    file: HostFile,
    open_layer: fn(HostFile) -> Result<L, ImageError>,
) -> Result<VirtualDisk<L>, ImageError> {
    // The last child is the deepest one. The files state the length of the chain,
    // so the search uses no recursion.
    let mut children = Vec::new();
    let mut outcome = visit(path, file, open_layer, &mut children).transpose();
    loop {
        let Some(child) = children.last_mut() else {
            return outcome.expect("without a child, the first file gave a result");
        };
        match outcome {
            Some(Ok(parent)) if child.layer.accepts_parent(parent.layer()) => {
                debug!(
                    path = %child.current.display(),
                    format = %L::FORMAT,
                    "resolved the parent of a differencing disk"
                );
                let child = children.pop().expect("the last child is there");
                outcome = Some(VirtualDisk::with_parent(child.layer, parent));
                continue;
            }
            Some(Ok(_)) => child.reject(ImageError::ParentMismatch),
            Some(Err(error)) => child.reject(error),
            None => {}
        }
        outcome = if let Some(path) = child.candidates.next() {
            child.current.clone_from(&path);
            HostFile::open(&path)
                .map_err(ImageError::Io)
                .and_then(|file| visit(&path, file, open_layer, &mut children))
                .transpose()
        } else {
            let tried = std::mem::take(&mut child.tried);
            children.pop();
            Some(Err(ParentSearchError { tried }.into()))
        };
    }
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
    file: HostFile,
    open_layer: fn(HostFile) -> Result<L, ImageError>,
    children: &mut Vec<Child<L>>,
) -> Result<Option<VirtualDisk<L>>, ImageError> {
    let path = std::fs::canonicalize(path)?;
    if children.iter().any(|child| child.path == path) {
        return Err(ImageError::ParentCycle(path));
    }
    if children.len() >= CHAIN_LIMIT {
        return Err(ImageError::ParentChainTooDeep);
    }
    let layer = open_layer(file)?;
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
}
