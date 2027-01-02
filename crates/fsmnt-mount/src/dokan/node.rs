//! The open files and directories of a mounted volume.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use fsmnt_vfs::{FsMetadata, OpenedTarget};

/// An open file or directory.
///
/// On a writable volume, all handles of one path share a node. So each program
/// sees the writes of the others, and a rename reaches each handle. On a
/// read-only volume, each handle has its own node.
///
/// A read takes the state only to copy the `target`. It works without the lock, so
/// two reads of one handle run at the same time.
pub(super) struct Node {
    state: Mutex<NodeState>,
}

pub(super) struct NodeState {
    /// The current path. A rename changes it.
    pub(super) path: Box<str>,
    /// What the object looked like last. This counts after its removal.
    pub(super) metadata: FsMetadata,
    /// The filesystem state. It opens when an operation needs it.
    pub(super) target: Option<Arc<OpenedTarget>>,
    /// Whether `target` accepts writes.
    pub(super) writable: bool,
    /// The handles that a program did not close yet.
    pub(super) users: usize,
    /// Whether the path was removed or replaced.
    pub(super) removed: bool,
}

impl Node {
    pub(super) fn new(
        path: Box<str>,
        metadata: FsMetadata,
        target: Option<Arc<OpenedTarget>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(NodeState {
                path,
                metadata,
                target,
                writable: false,
                users: 0,
                removed: false,
            }),
        })
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap()
    }
}

/// The state that Dokan keeps for one handle.
pub(super) struct FileHandle {
    pub(super) node: Arc<Node>,
    /// Whether this handle still counts in [`NodeState::users`].
    counted: AtomicBool,
}

impl FileHandle {
    pub(super) fn new(node: Arc<Node>) -> Self {
        node.lock().users += 1;
        Self {
            node,
            counted: AtomicBool::new(true),
        }
    }

    /// Record that the program closed this handle.
    ///
    /// Windows can still write cached data through it after that.
    pub(super) fn closed_by_program(&self) {
        if self.counted.swap(false, Ordering::Relaxed) {
            self.node.lock().users -= 1;
        }
    }
}

impl Drop for FileHandle {
    fn drop(&mut self) {
        self.closed_by_program();
    }
}

/// The nodes of a writable volume, by path.
#[derive(Default)]
pub(super) struct Nodes {
    by_path: HashMap<Box<str>, Weak<Node>>,
}

impl Nodes {
    pub(super) fn get(&self, path: &str) -> Option<Arc<Node>> {
        self.by_path.get(path)?.upgrade()
    }

    pub(super) fn insert(&mut self, path: Box<str>, node: &Arc<Node>) {
        self.by_path.insert(path, Arc::downgrade(node));
    }

    pub(super) fn remove(&mut self, path: &str) -> Option<Arc<Node>> {
        self.by_path.remove(path)?.upgrade()
    }

    /// Drop the entry of `path` if the last handle is about to close.
    pub(super) fn release(&mut self, path: &str, node: &Arc<Node>) {
        if Arc::strong_count(node) == 1
            && self
                .by_path
                .get(path)
                .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(node)))
        {
            self.by_path.remove(path);
        }
    }

    /// Return each node at or below `path`, with the rest of its path.
    ///
    /// Windows ignores case, so a handle can use another spelling of a renamed
    /// directory. `exact` tells the caller that the spelling is the same.
    pub(super) fn at_or_below(&self, path: &str) -> Vec<Below> {
        self.by_path
            .iter()
            .filter_map(|(key, node)| {
                let (start, rest) = key.split_at_checked(path.len())?;
                let matches =
                    start.eq_ignore_ascii_case(path) && (rest.is_empty() || rest.starts_with('/'));
                Some(Below {
                    exact: start == path,
                    rest: rest.into(),
                    path: key.clone(),
                    node: matches.then(|| node.upgrade()).flatten()?,
                })
            })
            .collect()
    }
}

/// An entry of [`Nodes::at_or_below`].
pub(super) struct Below {
    pub(super) path: Box<str>,
    pub(super) rest: Box<str>,
    pub(super) exact: bool,
    pub(super) node: Arc<Node>,
}
