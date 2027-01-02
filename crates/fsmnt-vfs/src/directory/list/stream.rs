//! Listings of a host whose directories have no positions.
//!
//! The position of an entry is its number in the listing. The system continues a listing
//! only where it is, so the handle keeps the listing with its last entries.

use std::fs::{self, ReadDir};
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use super::{Visitor, file_id, file_kind, metadata_from_std};
use crate::{FileKind, FsMetadata, ListDetail, ListEntry, ListOutcome, ListPosition};

/// The entries that the handle keeps.
const PART: usize = 256;

/// The listing of an open directory. A request takes it, and puts it back at its end.
pub(super) struct Entries(Mutex<Option<Listing>>);

struct Listing {
    rest: ReadDir,
    /// The last entries that came from the system.
    part: Vec<Entry>,
    /// The number of entries before this part.
    first: u64,
}

struct Entry {
    name: String,
    kind: Option<FileKind>,
    file_id: Option<u64>,
    metadata: FsMetadata,
}

impl Entries {
    /// Returns an error if the directory cannot be listed.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Listing::new(path).map(|listing| Self(Mutex::new(Some(listing))))
    }

    pub(super) fn list(
        &self,
        path: &Path,
        from: ListPosition,
        _detail: ListDetail,
        visit: &mut Visitor<'_>,
    ) -> io::Result<ListOutcome> {
        let from = from.to_raw();
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        let mut listing = match kept {
            // A listing from the start shows the directory as it is now. Another request can
            // also be in front of this one.
            Some(listing) if from != 0 && listing.first <= from => listing,
            _ => Listing::new(path)?,
        };
        let outcome = listing.give(from, visit);
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(listing);
        outcome
    }
}

impl Listing {
    fn new(path: &Path) -> io::Result<Self> {
        Ok(Self {
            rest: fs::read_dir(path)?,
            part: Vec::new(),
            first: 0,
        })
    }

    fn give(&mut self, from: u64, visit: &mut Visitor<'_>) -> io::Result<ListOutcome> {
        loop {
            for (entry, number) in self.part.iter().zip(self.first..) {
                if number < from {
                    continue;
                }
                let mut visible = ListEntry::new(&entry.name, ListPosition::from_raw(number + 1));
                visible.kind = entry.kind;
                visible.file_id = entry.file_id;
                visible.metadata = Some(&entry.metadata);
                if visit(&visible).is_break() {
                    return Ok(ListOutcome::Stopped);
                }
            }
            if !self.load()? {
                return Ok(ListOutcome::End);
            }
        }
    }

    /// Reads the next part. Returns `false` at the end, and then keeps the last part.
    fn load(&mut self) -> io::Result<bool> {
        let mut part = Vec::new();
        for entry in self.rest.by_ref() {
            let entry = entry?;
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                // Another program removed it in between.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            part.push(Entry {
                name: entry.file_name().to_string_lossy().into_owned(),
                kind: file_kind(metadata.file_type()),
                file_id: file_id(&metadata),
                metadata: metadata_from_std(&metadata),
            });
            if part.len() == PART {
                break;
            }
        }
        if part.is_empty() {
            return Ok(false);
        }
        self.first += self.part.len() as u64;
        self.part = part;
        Ok(true)
    }
}
