//! The entries of a directory, from its index.
//!
//! The index has only the name of an entry as its key. So a handle keeps the last names that
//! it gave, and a listing continues after one of them.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::ControlFlow;

use fs_ntfs::indexes::NtfsFileNameIndex;
use fs_ntfs::structured_values::{NtfsFileAttributeFlags, NtfsFileNameRef};
use fs_ntfs::{Ntfs, NtfsError, NtfsFile, NtfsFileNamespace, NtfsFileReference, U16StrLe};
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_to_vec};
use fsmnt_vfs::{
    FileKind, FsEntry, FsEntryFlags, FsMetadata, ListEntry, ListOutcome, ListPosition,
};
use spin::Mutex;

use super::{details, entry_flags, link, ntfs_time_to_datetime};
use crate::adapter::ListVisitor;

/// The names of the last call that a handle keeps. A system asks for fewer entries at a time.
const MAX_NAMES: usize = 4096;

/// A name in UTF-16LE, and the position after its entry.
#[derive(Debug)]
struct Place {
    position: u64,
    name: Vec<u8>,
}

impl Place {
    fn try_clone(&self) -> Result<Self, OutOfMemory> {
        Ok(Self {
            position: self.position,
            name: try_to_vec(&self.name)?,
        })
    }
}

#[derive(Debug, Default)]
struct Names {
    /// The last entries of the last call.
    last: VecDeque<Place>,
    /// Older entries: each one after which the volume changed. So a position without a name
    /// is a number of entries after the place before it.
    older: Vec<Place>,
    /// The state of the volume at the last entry.
    state: usize,
    /// Whether the index of a damaged volume has names in the wrong order. A search would
    /// skip some of them, so the listing counts the entries.
    is_unsorted: bool,
}

/// The names that an open directory gave.
#[derive(Debug, Default)]
pub(super) struct ListNames(Mutex<Names>);

/// One call that lists a directory. The handle gets its names when it ends.
#[derive(Debug)]
pub(super) struct Pass<'n> {
    names: &'n ListNames,
    /// The last place before the call that has a name.
    before: Option<Place>,
    from: u64,
    /// The position after the last entry that the visitor took.
    position: u64,
    taken: VecDeque<Place>,
    older: Vec<Place>,
    state: usize,
    /// Whether the volume changed after the last entry, which then has to keep its name.
    has_changed: bool,
    is_unsorted: bool,
}

/// Where a part of a listing starts: after an entry, and after a number of entries that
/// follow it.
#[derive(Debug)]
pub(super) struct Start {
    after: Option<Vec<u8>>,
    skipped: u64,
}

impl ListNames {
    pub(super) fn pass(&self, from: ListPosition) -> Result<Pass<'_>, OutOfMemory> {
        let from = from.to_raw();
        let names = self.0.lock();
        let places = names.last.iter().chain(&names.older);
        let before = places
            .filter(|place| place.position <= from && from != 0)
            .max_by_key(|place| place.position)
            .map(Place::try_clone)
            .transpose()?;
        let mut pass = Pass {
            names: self,
            before: None,
            from,
            position: from,
            taken: VecDeque::new(),
            older: Vec::new(),
            state: names.state,
            has_changed: false,
            is_unsorted: names.is_unsorted,
        };
        drop(names);
        match before {
            // A call without an entry must not lose the name before it.
            Some(place) if place.position == from => pass.keep(place.name)?,
            before => pass.before = before,
        }
        Ok(pass)
    }
}

impl Pass<'_> {
    fn keep(&mut self, name: Vec<u8>) -> Result<(), OutOfMemory> {
        self.taken.try_reserve(1)?;
        if self.taken.len() == MAX_NAMES {
            self.taken.pop_front();
        }
        let position = self.position;
        self.taken.push_back(Place { position, name });
        self.keep_changed()
    }

    fn keep_changed(&mut self) -> Result<(), OutOfMemory> {
        if self.has_changed
            && let Some(last) = self.taken.back()
        {
            try_push(&mut self.older, last.try_clone()?)?;
            self.has_changed = false;
        }
        Ok(())
    }

    /// Tells the state of the volume that the next part had.
    pub(super) fn set_state(&mut self, state: usize) -> Result<(), OutOfMemory> {
        self.has_changed |= self.state != state;
        self.state = state;
        self.keep_changed()
    }

    pub(super) fn start(&self) -> Result<Start, OutOfMemory> {
        let place = self.taken.back().or(self.before.as_ref());
        let place = place.filter(|_| !self.is_unsorted);
        Ok(Start {
            after: place.map(|place| try_to_vec(&place.name)).transpose()?,
            skipped: self.position - place.map_or(0, |place| place.position),
        })
    }

    /// Gives an entry to the visitor.
    pub(super) fn visit(
        &mut self,
        listed: Listed,
        visit: &mut ListVisitor<'_>,
    ) -> Result<ControlFlow<()>, OutOfMemory> {
        let next = self.position.saturating_add(1);
        let next = ListPosition::from_raw(next.min(ListPosition::MAX.to_raw()));
        let mut entry = ListEntry::new(&listed.entry.name, next);
        entry.flags = listed.entry.flags;
        entry.file_id = listed.entry.file_id;
        entry.kind = Some(listed.kind);
        entry.metadata = Some(&listed.entry.metadata);
        self.is_unsorted |= listed.is_unsorted;
        if visit(&entry).is_break() {
            return Ok(ControlFlow::Break(()));
        }
        self.position = next.to_raw();
        self.keep(listed.key)?;
        Ok(ControlFlow::Continue(()))
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        let mut names = self.names.0.lock();
        // Another pass gave these positions to other entries.
        let from = self.from;
        names
            .older
            .retain(|place| place.position <= from && from != 0);
        // Without memory, a much older position can lead to another entry.
        if names.older.try_reserve(self.older.len()).is_ok() {
            names.older.append(&mut self.older);
        }
        let _old = core::mem::replace(&mut names.last, core::mem::take(&mut self.taken));
        names.state = self.state;
        names.is_unsorted |= self.is_unsorted;
    }
}

/// An entry of a directory.
#[derive(Debug)]
pub(super) struct Listed {
    pub(super) entry: FsEntry,
    kind: FileKind,
    /// The name as the index has it.
    key: Vec<u8>,
    /// Whether the entry before this one belongs after it.
    is_unsorted: bool,
}

/// Returns an entry, or `None` for a name that must never be in a listing.
fn entry_of(
    reference: NtfsFileReference,
    name: &NtfsFileNameRef<'_>,
) -> Result<Option<FsEntry>, NtfsError> {
    let text = name.try_name()?;
    // NTFS indexes normally hold neither, but a damaged index can.
    if text == "." || text == ".." {
        return Ok(None);
    }
    let attributes = name.file_attributes();
    let is_reparse_point = attributes.contains(NtfsFileAttributeFlags::REPARSE_POINT);
    Ok(Some(FsEntry {
        name: text,
        flags: entry_flags(reference, name.namespace(), is_reparse_point),
        file_id: Some(reference.file_record_number()),
        metadata: FsMetadata {
            size: name.data_size(),
            allocated: Some(name.allocated_size()),
            is_dir: name.is_directory(),
            is_symlink: is_reparse_point && link::is_link(name.reparse_point_tag()),
            created: ntfs_time_to_datetime(name.creation_time()),
            modified: ntfs_time_to_datetime(name.modification_time()),
            accessed: ntfs_time_to_datetime(name.access_time()),
            readonly: attributes.contains(NtfsFileAttributeFlags::READ_ONLY),
            hidden: attributes.contains(NtfsFileAttributeFlags::HIDDEN),
            system: attributes.contains(NtfsFileAttributeFlags::SYSTEM),
        },
    }))
}

fn kind_of(name: &NtfsFileNameRef<'_>) -> FileKind {
    let is_reparse_point = name
        .file_attributes()
        .contains(NtfsFileAttributeFlags::REPARSE_POINT);
    let special = is_reparse_point
        .then(|| details::kind_of_tag(name.reparse_point_tag()))
        .flatten();
    special.unwrap_or(if name.is_directory() {
        FileKind::Directory
    } else {
        FileKind::File
    })
}

/// Reads all entries.
pub(super) fn all<R: Read + Seek>(
    directory: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<Vec<FsEntry>, NtfsError> {
    let index = directory.directory_index(reader)?;
    let mut entries = Vec::new();
    let mut found = index.entries();
    while let Some(entry) = found.next(reader) {
        let entry = entry?;
        let Some(Ok(name)) = entry.key_ref() else {
            continue;
        };
        if let Some(entry) = entry_of(entry.file_reference(), &name)? {
            try_push(&mut entries, entry)?;
        }
    }
    Ok(entries)
}

/// Gives the entries from `start` to `visit`, until it breaks.
pub(super) fn read<R: Read + Seek>(
    ntfs: &Ntfs,
    directory: &NtfsFile<'_>,
    reader: &mut R,
    start: &Start,
    mut visit: impl FnMut(Listed) -> Result<ControlFlow<()>, OutOfMemory>,
) -> Result<ListOutcome, NtfsError> {
    let index = directory.directory_index(reader)?;
    let mut entries = match &start.after {
        Some(name) => NtfsFileNameIndex::entries_after(&index, reader, &U16StrLe(name))?,
        None => index.entries(),
    };
    let mut skipped = start.skipped;
    let mut before: Option<Vec<u8>> = None;
    while let Some(entry) = entries.next(reader) {
        let entry = entry?;
        let Some(Ok(name)) = entry.key_ref() else {
            continue;
        };
        let Some(mut found) = entry_of(entry.file_reference(), &name)? else {
            continue;
        };
        let text = name.name();
        let order = |before: &Vec<u8>| {
            NtfsFileNameIndex::compare_names(ntfs, &U16StrLe(before), &text) != Ordering::Less
        };
        let is_unsorted = before.as_ref().is_some_and(order);
        let key = try_to_vec(text.0)?;
        if skipped > 0 {
            skipped -= 1;
            before = Some(key);
            continue;
        }
        // The short name always has its long one in the same directory.
        if name.namespace() == NtfsFileNamespace::Dos {
            found.flags |= FsEntryFlags::SHORT_ALIAS;
        }
        before = Some(try_to_vec(&key)?);
        let listed = Listed {
            entry: found,
            kind: kind_of(&name),
            key,
            is_unsorted,
        };
        if visit(listed)?.is_break() {
            return Ok(ListOutcome::Stopped);
        }
    }
    Ok(ListOutcome::End)
}
