//! The open files of a writer.
//!
//! # Locks of an open file
//!
//! - `data` protects the clusters. A read and a write share it. A change that
//!   frees clusters of the file has it alone.
//! - `growth` orders the writes that need new clusters or that move the end of
//!   the valid data. The others do not wait for it.
//! - The spin lock of the state is only for a few instructions.
//!
//! A thread locks `data`, then `growth`, then the metadata of the volume, and
//! then a spin lock. It never has the locks of two open files.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_push, try_to_vec};
use fsmnt_parser_core::sync::{Lock, LockRank, Locks};
use spin::{Mutex, RwLock};

use super::content::Content;
use crate::error::{NtfsError, Result};
use crate::usn_journal::UsnReason;

/// An open file, directory or stream of an [`NtfsWriter`](super::NtfsWriter).
///
/// The handle stays valid after a move, and after the file is removed. The
/// clusters of a removed file become free when its last handle is gone.
#[derive(Clone)]
pub struct NtfsHandle {
    volume: Shared<()>,
    node: Shared<Node>,
}

impl core::fmt::Debug for NtfsHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NtfsHandle").finish_non_exhaustive()
    }
}

/// A file or directory that an operation works on.
///
/// Most methods of an [`NtfsWriter`](super::NtfsWriter) take a path or a handle for it. A
/// handle also finds the file after a move, but not after its last name is removed.
#[derive(Clone, Copy, Debug)]
pub enum NtfsTarget<'a> {
    /// A path from the root directory.
    Path(&'a str),
    /// An open file, or an open stream of it.
    Handle(&'a NtfsHandle),
}

impl<'a> From<&'a str> for NtfsTarget<'a> {
    fn from(path: &'a str) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a String> for NtfsTarget<'a> {
    fn from(path: &'a String) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a NtfsHandle> for NtfsTarget<'a> {
    fn from(handle: &'a NtfsHandle) -> Self {
        Self::Handle(handle)
    }
}

/// Where the record of an open file is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Place {
    /// The reference to the file record.
    Linked(u64),
    /// The file is removed. The writer has its attributes in memory, under this
    /// number.
    Detached(u64),
    /// The file is removed, and its clusters are free.
    Closed,
}

struct State {
    place: Place,
    /// Never changes. A change of the file stores a new one.
    content: Shared<Content>,
    /// The time of writes that the file record does not have yet.
    written: Option<u64>,
    /// The changes that the journal has, without the record of the end.
    logged: UsnReason,
    /// The changes that the journal does not have yet.
    unlogged: UsnReason,
}

pub(super) struct Node {
    /// The name of the stream, in UTF-16LE.
    pub(super) name: Vec<u8>,
    pub(super) is_system: bool,
    pub(super) data: Lock<()>,
    pub(super) growth: Lock<()>,
    state: RwLock<State>,
}

/// What the journal and the file record must still get.
pub(super) struct Unfinished {
    pub(super) written: Option<u64>,
    pub(super) logged: UsnReason,
    pub(super) unlogged: UsnReason,
}

impl Node {
    pub(super) fn new(
        locks: Locks,
        reference: u64,
        (name, is_system): (&[u8], bool),
        content: Content,
    ) -> Result<Self> {
        Ok(Self {
            name: try_to_vec(name)?,
            is_system,
            data: Lock::new(locks, LockRank::File, ())?,
            growth: Lock::new(locks, LockRank::FileGrowth, ())?,
            state: RwLock::new(State {
                place: Place::Linked(reference),
                content: Shared::try_new(content)?,
                written: None,
                logged: UsnReason::empty(),
                unlogged: UsnReason::empty(),
            }),
        })
    }

    pub(super) fn place(&self) -> Place {
        self.state.read().place
    }

    pub(super) fn set_place(&self, place: Place) {
        self.state.write().place = place;
    }

    /// Returns the current content, unless the clusters are free.
    pub(super) fn content(&self) -> Result<Shared<Content>> {
        let state = self.state.read();
        if state.place == Place::Closed {
            return Err(NtfsError::UnknownHandle);
        }
        Ok(state.content.clone())
    }

    /// Stores new content, which a change gave the file.
    pub(super) fn set_content(&self, content: Shared<Content>) {
        // The old content goes after the lock is open.
        let _old = core::mem::replace(&mut self.state.write().content, content);
    }

    /// Notes a write that changed no metadata.
    pub(super) fn note_write(&self, time: u64, reason: UsnReason) {
        let mut state = self.state.write();
        state.written = Some(time);
        let new = reason.difference(state.logged);
        state.unlogged |= new;
    }

    pub(super) fn unfinished(&self) -> Unfinished {
        let state = self.state.read();
        Unfinished {
            written: state.written,
            logged: state.logged,
            unlogged: state.unlogged,
        }
    }

    /// Forgets what the file record and the journal have now.
    pub(super) fn finish(&self, done: &Unfinished, logged: UsnReason) {
        let mut state = self.state.write();
        if state.written == done.written {
            state.written = None;
        }
        state.unlogged &= !logged;
        state.logged |= logged;
    }

    /// Returns the time of writes that the file record does not have yet.
    pub(super) fn written(&self) -> Option<u64> {
        self.state.read().written
    }

    /// Forgets the time of the writes, because the file got another one.
    pub(super) fn forget_time(&self) {
        self.state.write().written = None;
    }

    fn has_work(&self) -> bool {
        let state = self.state.read();
        match state.place {
            Place::Linked(_) => {
                state.written.is_some() || !(state.logged | state.unlogged).is_empty()
            }
            Place::Detached(_) => true,
            Place::Closed => false,
        }
    }
}

/// The open files. Each has one node, which all its handles share.
pub(super) struct Registry {
    volume: Shared<()>,
    nodes: Mutex<Vec<Shared<Node>>>,
}

impl core::fmt::Debug for Registry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Registry").finish_non_exhaustive()
    }
}

impl Registry {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            volume: Shared::try_new(())?,
            nodes: Mutex::new(Vec::new()),
        })
    }

    /// Opens a node, or the one that the same stream already has.
    ///
    /// The caller shares the metadata, so nobody removes the file now.
    pub(super) fn open(&self, node: Shared<Node>) -> Result<NtfsHandle> {
        self.reserve()?;
        let mut nodes = self.nodes.lock();
        // Nobody needs a node without a handle and without work.
        nodes.retain(|node| !Shared::is_only_owner(node) || node.has_work());
        let place = node.place();
        let mut same = nodes.iter();
        let same = same.find(|other| other.place() == place && other.name == node.name);
        let node = if let Some(same) = same {
            same.clone()
        } else {
            try_push(&mut nodes, node.clone())?;
            node
        };
        Ok(self.handle(node))
    }

    /// Makes sure that one [`open`](Self::open) does not fail, while the caller
    /// has the metadata alone.
    pub(super) fn reserve(&self) -> Result<()> {
        Ok(self.nodes.lock().try_reserve(1)?)
    }

    fn handle(&self, node: Shared<Node>) -> NtfsHandle {
        NtfsHandle {
            volume: self.volume.clone(),
            node,
        }
    }

    /// Returns the node of a handle of this volume.
    pub(super) fn get<'h>(&self, handle: &'h NtfsHandle) -> Result<&'h Node> {
        if !Shared::is_same(&self.volume, &handle.volume) {
            return Err(NtfsError::UnknownHandle);
        }
        Ok(&handle.node)
    }

    /// Whether `wanted` is true for a node that has a handle.
    pub(super) fn is_open(&self, wanted: impl Fn(&Node) -> bool) -> bool {
        let nodes = self.nodes.lock();
        let mut open = nodes.iter().filter(|node| !Shared::is_only_owner(node));
        open.any(|node| wanted(node))
    }

    pub(super) fn for_each(&self, mut visit: impl FnMut(&Node)) {
        for node in self.nodes.lock().iter() {
            visit(node);
        }
    }

    /// Returns a node for which `wanted` is true.
    pub(super) fn find(&self, wanted: impl Fn(&Node) -> bool) -> Option<Shared<Node>> {
        let nodes = self.nodes.lock();
        nodes.iter().find(|node| wanted(node)).cloned()
    }

    /// Removes a node with work that has no handle, and returns it.
    pub(super) fn take_idle(&self) -> Option<Shared<Node>> {
        let mut nodes = self.nodes.lock();
        nodes.retain(|node| !Shared::is_only_owner(node) || node.has_work());
        let index = nodes.iter().position(Shared::is_only_owner)?;
        Some(nodes.swap_remove(index))
    }
}
