//! The inode numbers of the mounted tree.

use std::collections::HashMap;

/// Inode number of the root directory.
pub(super) const ROOT_INO: u64 = 1;

/// The tree of all names that have an inode number.
///
/// FUSE identifies each file by a number, and a filesystem source uses paths.
/// An entry stores only its parent and its own name, so a rename of a directory
/// also moves each path below it.
pub(super) struct Inodes {
    entries: HashMap<u64, Entry>,
    next_ino: u64,
}

struct Entry {
    /// The parent and the name. `None` after the name was removed.
    location: Option<(u64, Box<str>)>,
    children: HashMap<Box<str>, u64>,
    /// How many times the kernel got this number and did not forget it.
    lookups: u64,
}

impl Entry {
    fn new(location: Option<(u64, Box<str>)>) -> Self {
        Self {
            location,
            children: HashMap::new(),
            lookups: 0,
        }
    }
}

impl Inodes {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::from([(ROOT_INO, Entry::new(None))]),
            next_ino: ROOT_INO + 1,
        }
    }

    /// Return the path of `ino`, or `None` if it has no name any more.
    pub(super) fn path(&self, ino: u64) -> Option<String> {
        let mut names = Vec::new();
        let mut current = ino;
        while current != ROOT_INO {
            let (parent, name) = self.entries.get(&current)?.location.as_ref()?;
            names.push(&**name);
            current = *parent;
        }
        names.reverse();
        Some(names.join("/"))
    }

    /// Return whether the kernel has `ino`, so that a request can come for it.
    pub(super) fn is_known(&self, ino: u64) -> bool {
        self.entries
            .get(&ino)
            .is_some_and(|entry| entry.lookups > 0)
    }

    /// Return the number of `name` in `parent`, if it has one.
    pub(super) fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.entries.get(&parent)?.children.get(name).copied()
    }

    /// Return the number of `name` in `parent`, and give it one if necessary.
    ///
    /// Returns `None` if `parent` is unknown.
    pub(super) fn insert(&mut self, parent: u64, name: &str) -> Option<u64> {
        let directory = self.entries.get_mut(&parent)?;
        if let Some(&ino) = directory.children.get(name) {
            return Some(ino);
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        directory.children.insert(name.into(), ino);
        self.entries
            .insert(ino, Entry::new(Some((parent, name.into()))));
        Some(ino)
    }

    /// Record that a reply gives `ino` to the kernel.
    pub(super) fn remember(&mut self, ino: u64) {
        if let Some(entry) = self.entries.get_mut(&ino) {
            entry.lookups += 1;
        }
    }

    /// Record that the kernel dropped `count` references to `ino`.
    pub(super) fn forget(&mut self, ino: u64, count: u64) {
        if let Some(entry) = self.entries.get_mut(&ino) {
            entry.lookups = entry.lookups.saturating_sub(count);
            self.drop_unused(ino);
        }
    }

    /// Take the name of `name` in `parent` away.
    ///
    /// The number stays valid until the kernel forgets it, because a program
    /// can still have the file open. A new file with this name gets a new one.
    pub(super) fn remove(&mut self, parent: u64, name: &str) {
        let Some(directory) = self.entries.get_mut(&parent) else {
            return;
        };
        let Some(ino) = directory.children.remove(name) else {
            return;
        };
        if let Some(entry) = self.entries.get_mut(&ino) {
            entry.location = None;
            self.drop_unused(ino);
        }
    }

    /// Move a name, and take the name of a file that it replaces away.
    pub(super) fn rename(&mut self, from: (u64, &str), to: (u64, &str)) {
        if from == to {
            return;
        }
        self.remove(to.0, to.1);
        let Some(ino) = self
            .entries
            .get_mut(&from.0)
            .and_then(|directory| directory.children.remove(from.1))
        else {
            return;
        };
        if let Some(entry) = self.entries.get_mut(&ino) {
            entry.location = Some((to.0, to.1.into()));
        }
        if let Some(directory) = self.entries.get_mut(&to.0) {
            directory.children.insert(to.1.into(), ino);
        }
    }

    /// Drop an entry that neither the tree nor the kernel can reach.
    fn drop_unused(&mut self, ino: u64) {
        if ino != ROOT_INO
            && self
                .entries
                .get(&ino)
                .is_some_and(|entry| entry.location.is_none() && entry.lookups == 0)
        {
            self.entries.remove(&ino);
        }
    }
}

#[cfg(test)]
mod tests;
