//! The open files and directories of a mounted volume.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};

use fsmnt_vfs::{FsMetadata, OpenedTarget};

use crate::paths::rest_below;

/// An open file or directory.
///
/// On a writable volume, all handles of one path share a node. So each program
/// sees the writes of the others, and a rename reaches each handle. On a
/// read-only volume, each handle has its own node.
///
/// A request takes the locks in the order of the fields. It keeps `access` and `end`
/// while the filesystem works, and `state` only to copy a value.
pub(super) struct Node {
    /// Shared by each request that uses the path or the target. So a rename, a
    /// removal and a change of the attributes wait for these requests. They have the
    /// lock alone, and can close the target.
    access: RwLock<()>,
    /// Shared by the writes at a position. An append and a change of the size have it
    /// alone, because the file must not get longer or shorter in between.
    end: RwLock<()>,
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
    /// The handles that Windows did not release yet. It can write cached data
    /// through a handle that the program closed.
    handles: usize,
    /// Whether the path was removed or replaced.
    pub(super) removed: bool,
    /// The number of names of the file and its identifier, after a program asked for them.
    pub(super) numbers: Option<(u32, u64)>,
}

impl NodeState {
    /// Uses `target` for reads and writes, unless the node has such a target.
    ///
    /// Returns the target that the node does not need. The caller drops it after the
    /// lock, because the filesystem can have work to do when it closes a file.
    #[must_use = "drop it after the lock"]
    fn keep_writable(&mut self, target: Arc<OpenedTarget>) -> Option<Arc<OpenedTarget>> {
        if self.writable && self.target.is_some() {
            return Some(target);
        }
        self.writable = true;
        self.target.replace(target)
    }
}

impl Node {
    pub(super) fn new(
        path: Box<str>,
        metadata: FsMetadata,
        target: Option<Arc<OpenedTarget>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            access: RwLock::new(()),
            end: RwLock::new(()),
            state: Mutex::new(NodeState {
                path,
                metadata,
                target,
                writable: false,
                users: 0,
                handles: 0,
                removed: false,
                numbers: None,
            }),
        })
    }

    /// Keeps the path and the target during a request.
    pub(super) fn share(&self) -> RwLockReadGuard<'_, ()> {
        self.access.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no request uses the path or the target.
    pub(super) fn alone(&self) -> RwLockWriteGuard<'_, ()> {
        self.access.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets other writes run, but no append and no change of the size.
    pub(super) fn share_end(&self) -> RwLockReadGuard<'_, ()> {
        self.end.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no request writes to the file.
    pub(super) fn keep_end(&self) -> RwLockWriteGuard<'_, ()> {
        self.end.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, NodeState> {
        self.state.lock().unwrap()
    }

    /// Returns the path, or `None` if the object is not there any more.
    pub(super) fn path(&self) -> Option<Box<str>> {
        let state = self.lock();
        (!state.removed).then(|| state.path.clone())
    }

    /// Uses `target` for reads, unless the node has a target. Returns what it uses.
    pub(super) fn keep_target(&self, target: &Arc<OpenedTarget>) -> Arc<OpenedTarget> {
        Arc::clone(self.lock().target.get_or_insert_with(|| Arc::clone(target)))
    }

    /// Uses `target` for reads and writes, unless the node has such a target. Returns
    /// what it uses.
    pub(super) fn keep_writable(&self, target: Arc<OpenedTarget>) -> Arc<OpenedTarget> {
        let (kept, unused) = {
            let mut state = self.lock();
            let unused = state.keep_writable(Arc::clone(&target));
            (state.target.clone().unwrap_or(target), unused)
        };
        drop(unused);
        kept
    }

    /// Closes the target. It opens again when an operation needs it.
    ///
    /// The caller has the node [`alone`](Self::alone), so nobody else uses the target.
    pub(super) fn close(&self) {
        let target = {
            let mut state = self.lock();
            state.writable = false;
            state.target.take()
        };
        drop(target);
    }
}

/// The state that Dokan keeps for one handle.
pub(super) struct FileHandle {
    pub(super) node: Arc<Node>,
    /// Whether this handle still counts in [`NodeState::users`].
    counted: AtomicBool,
}

impl FileHandle {
    /// Makes a handle. `writable` is a target for writes that the program opened.
    ///
    /// Returns also the target that the node does not need. See
    /// [`NodeState::keep_writable`].
    pub(super) fn new(
        node: Arc<Node>,
        writable: Option<Arc<OpenedTarget>>,
    ) -> (Self, Option<Arc<OpenedTarget>>) {
        let unused = {
            let mut state = node.lock();
            state.users += 1;
            state.handles += 1;
            writable.and_then(|target| state.keep_writable(target))
        };
        let handle = Self {
            node,
            counted: AtomicBool::new(true),
        };
        (handle, unused)
    }

    /// Record that the program closed this handle.
    ///
    /// The last program also closes a file that it wrote. A host can show the new size
    /// and time in a listing only after that. Windows can still write cached data
    /// through the handle, and the file then opens again.
    pub(super) fn closed_by_program(&self) {
        if !self.counted.swap(false, Ordering::Relaxed) {
            return;
        }
        let target = {
            let mut state = self.node.lock();
            state.users -= 1;
            if state.users == 0 && state.writable {
                state.writable = false;
                state.target.take()
            } else {
                None
            }
        };
        drop(target);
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

    pub(super) fn remove(&mut self, path: &str) {
        self.by_path.remove(path);
    }

    /// Record that Windows released a handle, and forget the node with the last one.
    pub(super) fn release(&mut self, node: &Arc<Node>) {
        let mut state = node.lock();
        state.handles -= 1;
        if state.handles == 0 && self.has(&state.path, node) {
            self.by_path.remove(&state.path);
        }
    }

    /// Give a node the path `to`, unless its last handle closed in between.
    pub(super) fn move_node(&mut self, from: &str, to: Box<str>, node: &Arc<Node>) {
        let mut state = node.lock();
        if self.has(from, node) {
            self.by_path.remove(from);
        }
        if state.handles > 0 {
            self.insert(to.clone(), node);
        }
        state.path = to;
    }

    /// Return whether `node` is the node of `path`. A new file can have taken it.
    fn has(&self, path: &str, node: &Arc<Node>) -> bool {
        self.by_path
            .get(path)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(node)))
    }

    /// Return the nodes of the named streams of a file.
    pub(super) fn streams_of(&self, file: &str) -> Vec<Below> {
        let mut nodes = self.at_or_below(file);
        nodes.retain(|below| below.exact && below.rest.starts_with(':'));
        nodes
    }

    /// Return each node at or below `path`, with the rest of its path.
    ///
    /// Windows ignores case, so a handle can use another spelling of a renamed
    /// directory. `exact` tells the caller that the spelling is the same.
    pub(super) fn at_or_below(&self, path: &str) -> Vec<Below> {
        self.by_path
            .iter()
            .filter_map(|(key, node)| {
                let rest = rest_below(key, path)?;
                Some(Below {
                    exact: key.starts_with(path),
                    rest: rest.into(),
                    path: key.clone(),
                    node: node.upgrade()?,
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
