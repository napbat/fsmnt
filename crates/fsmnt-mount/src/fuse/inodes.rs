//! The inode numbers of the mounted tree.

use std::collections::HashMap;

use fuser::FileType;

/// Inode number of the root directory.
pub(super) const ROOT_INO: u64 = 1;

/// The files that have an inode number, and their names.
///
/// FUSE identifies each file by a number, and a filesystem source uses paths.
/// A name stores only the number of its directory, so a rename of a directory
/// also moves each path below it.
///
/// A file whose identifier is unique on the volume has it as its number, if the number is
/// free. So the hard links of a file share a number, and the file gets the same one again
/// after the kernel forgot it. The table then keeps only what the kernel knows. Each other
/// file keeps its entry, because nothing else could give it the same number.
pub(super) struct Inodes {
    entries: HashMap<u64, Entry>,
    /// The numbers of the files that could not get their identifier.
    renumbered: HashMap<u64, u64>,
    next_ino: u64,
}

/// What tells that two names lead to the same file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) kind: FileType,
    /// The identifier, if no other file of the volume has it.
    pub(super) id: Option<u64>,
}

#[derive(Default)]
struct Entry {
    /// The directories and the names, with the last one that was found at the end. Only a
    /// file can have more than one. It is empty for the root, and after a removal.
    names: Vec<(u64, Box<str>)>,
    children: HashMap<Box<str>, u64>,
    /// `None` if only a listing gave this name.
    identity: Option<Identity>,
    /// How many times the kernel got this number and did not forget it.
    lookups: u64,
}

impl Inodes {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::from([(ROOT_INO, Entry::default())]),
            renumbered: HashMap::new(),
            next_ino: ROOT_INO + 1,
        }
    }

    /// Return a path of `ino`, or `None` if it has no name any more.
    pub(super) fn path(&self, ino: u64) -> Option<String> {
        let mut names = Vec::new();
        let mut current = ino;
        while current != ROOT_INO {
            let (parent, name) = self.entries.get(&current)?.names.last()?;
            names.push(&**name);
            current = *parent;
        }
        names.reverse();
        Some(names.join("/"))
    }

    /// Return the directory that holds `ino`. The root is in itself.
    pub(super) fn parent(&self, ino: u64) -> u64 {
        self.entries
            .get(&ino)
            .and_then(|entry| entry.names.last())
            .map_or(ROOT_INO, |(parent, _)| *parent)
    }

    /// Return the number of names that the table has for `ino`.
    pub(super) fn names(&self, ino: u64) -> usize {
        self.entries.get(&ino).map_or(0, |entry| entry.names.len())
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

    /// Return the number that a listing shows for `name`, if `id` is unique.
    pub(super) fn listed(&mut self, parent: u64, name: &str, id: Option<u64>) -> Option<u64> {
        if let Some(ino) = self.child(parent, name) {
            return Some(ino);
        }
        match id {
            Some(id) => Some(self.with_id(id).unwrap_or(id)),
            None => self.insert(parent, name, None),
        }
    }

    /// Return the number of the file that `name` in `parent` leads to now.
    ///
    /// Returns `None` if `parent` is unknown.
    pub(super) fn found(&mut self, parent: u64, name: &str, identity: Identity) -> Option<u64> {
        if let Some(ino) = self.child(parent, name)
            && let Some(entry) = self.entries.get_mut(&ino)
        {
            let is_same = entry.identity.is_none_or(|known| {
                // The name of a directory counts more, because a program can work in it.
                known.kind == identity.kind
                    && (known.kind == FileType::Directory || known.id == identity.id)
            });
            if is_same {
                if entry.identity.is_none() {
                    entry.identity = Some(identity);
                    if let Some(id) = identity.id {
                        self.renumbered.insert(id, ino);
                    }
                }
                return Some(ino);
            }
            // Another program replaced the file in the source.
            self.remove(parent, name);
        }
        if identity.kind != FileType::Directory
            && let Some(ino) = identity.id.and_then(|id| self.with_id(id))
            && self.entries[&ino].identity == Some(identity)
        {
            self.link(ino, parent, name);
            return Some(ino);
        }
        self.insert(parent, name, Some(identity))
    }

    /// Give a number to a file that did not exist before. An older file with the same
    /// identifier is gone.
    pub(super) fn created(&mut self, parent: u64, name: &str, identity: Identity) -> Option<u64> {
        self.remove(parent, name);
        while let Some(older) = identity.id.and_then(|id| self.with_id(id)) {
            let (parent, name) = self.entries.get(&older)?.names.last()?.clone();
            self.remove(parent, &name);
        }
        self.insert(parent, name, Some(identity))
    }

    /// Give a file another name.
    pub(super) fn link(&mut self, ino: u64, parent: u64, name: &str) {
        self.remove(parent, name);
        if let Some(directory) = self.entries.get_mut(&parent) {
            directory.children.insert(name.into(), ino);
            if let Some(entry) = self.entries.get_mut(&ino) {
                entry.names.push((parent, name.into()));
            }
        }
    }

    /// Return the number of the file with an identifier, if it has a name.
    fn with_id(&self, id: u64) -> Option<u64> {
        let ino = self.renumbered.get(&id).copied().unwrap_or(id);
        let entry = self.entries.get(&ino)?;
        let has_id = entry.identity.is_some_and(|known| known.id == Some(id));
        (has_id && !entry.names.is_empty()).then_some(ino)
    }

    fn insert(&mut self, parent: u64, name: &str, identity: Option<Identity>) -> Option<u64> {
        if !self.entries.contains_key(&parent) {
            return None;
        }
        let id = identity.and_then(|identity| identity.id);
        let is_free = |id: &u64| *id > ROOT_INO && !self.entries.contains_key(id);
        let ino = id.filter(is_free).unwrap_or_else(|| {
            loop {
                let ino = self.next_ino;
                self.next_ino += 1;
                if !self.entries.contains_key(&ino) {
                    break ino;
                }
            }
        });
        if let Some(id) = id {
            if id == ino {
                self.renumbered.remove(&id);
            } else {
                self.renumbered.insert(id, ino);
            }
        }
        if let Some(directory) = self.entries.get_mut(&parent) {
            directory.children.insert(name.into(), ino);
        }
        let entry = Entry {
            names: vec![(parent, name.into())],
            identity,
            ..Entry::default()
        };
        self.entries.insert(ino, entry);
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
            entry.forget_name(parent, name);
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
            entry.forget_name(from.0, from.1);
            entry.names.push((to.0, to.1.into()));
        }
        if let Some(directory) = self.entries.get_mut(&to.0) {
            directory.children.insert(to.1.into(), ino);
        }
    }

    /// Drop an entry that the kernel does not know, if it could get the same number again
    /// or has no name. Do the same for the directories above it.
    fn drop_unused(&mut self, ino: u64) {
        let mut waiting = vec![ino];
        while let Some(ino) = waiting.pop() {
            let is_unused = |entry: &Entry| {
                let has_id = entry.identity.is_some_and(|identity| identity.id.is_some());
                entry.lookups == 0
                    && entry.children.is_empty()
                    && (entry.names.is_empty() || has_id)
            };
            if ino == ROOT_INO || !self.entries.get(&ino).is_some_and(is_unused) {
                continue;
            }
            let Some(entry) = self.entries.remove(&ino) else {
                continue;
            };
            if let Some(id) = entry.identity.and_then(|identity| identity.id)
                && self.renumbered.get(&id) == Some(&ino)
            {
                self.renumbered.remove(&id);
            }
            for (parent, name) in entry.names {
                if let Some(directory) = self.entries.get_mut(&parent) {
                    directory.children.remove(&name);
                    waiting.push(parent);
                }
            }
        }
    }
}

impl Entry {
    fn forget_name(&mut self, parent: u64, name: &str) {
        self.names
            .retain(|known| (known.0, &*known.1) != (parent, name));
    }
}

#[cfg(test)]
mod tests;
