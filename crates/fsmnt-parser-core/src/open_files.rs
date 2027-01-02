//! The files that a writer has open.
//!
//! A writer must know all open files, because a move or a removal through a path
//! changes them too. Many threads can open and read files at the same time. The
//! locks here only protect lists and numbers in memory, so nobody waits for the
//! device while it has one.

use alloc::vec::Vec;
use core::fmt;

use spin::Mutex;

use crate::memory::{OutOfMemory, Shared};

/// An open file with the state `F`. The clones of a handle share it.
///
/// Only the [`OpenFiles`] that made the handle give access to the state.
pub struct OpenFile<F> {
    volume: Shared<()>,
    file: Shared<F>,
}

impl<F> Clone for OpenFile<F> {
    fn clone(&self) -> Self {
        Self {
            volume: self.volume.clone(),
            file: self.file.clone(),
        }
    }
}

impl<F> fmt::Debug for OpenFile<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenFile").finish_non_exhaustive()
    }
}

/// Recognizes the handles of one [`OpenFiles`].
#[derive(Clone, Debug)]
pub struct FilesOwner(Shared<()>);

impl FilesOwner {
    /// Returns the state of an open file, or `None` if the handle belongs to
    /// another volume.
    #[must_use]
    pub fn get<'h, F>(&self, handle: &'h OpenFile<F>) -> Option<&'h F> {
        Shared::is_same(&self.0, &handle.volume).then_some(&*handle.file)
    }
}

/// The open files of one volume.
pub struct OpenFiles<F> {
    volume: Shared<()>,
    files: Mutex<Vec<Shared<F>>>,
}

impl<F> fmt::Debug for OpenFiles<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenFiles").finish_non_exhaustive()
    }
}

impl<F> OpenFiles<F> {
    /// Makes an empty list.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn new() -> Result<Self, OutOfMemory> {
        Ok(Self {
            volume: Shared::try_new(())?,
            files: Mutex::new(Vec::new()),
        })
    }

    /// Returns what tells the handles of this volume from other ones, for a check
    /// that does not need the list.
    #[must_use]
    pub fn owner(&self) -> FilesOwner {
        FilesOwner(self.volume.clone())
    }

    /// Opens the file that `is_same` finds, or else `file`.
    ///
    /// The list forgets each file without a handle, unless `must_stay` is true
    /// for it.
    ///
    /// # Errors
    ///
    /// Returns an error if an allocation fails.
    pub fn open(
        &self,
        file: Shared<F>,
        is_same: impl Fn(&F) -> bool,
        must_stay: impl Fn(&F) -> bool,
    ) -> Result<OpenFile<F>, OutOfMemory> {
        let mut files = self.files.lock();
        files.retain(|file| !Shared::is_only_owner(file) || must_stay(file) || is_same(file));
        let file = if let Some(open) = files.iter().find(|file| is_same(file)) {
            open.clone()
        } else {
            files.try_reserve(1)?;
            files.push(file.clone());
            file
        };
        Ok(OpenFile {
            volume: self.volume.clone(),
            file,
        })
    }

    /// Returns the state of an open file, or `None` if the handle belongs to
    /// another volume.
    #[must_use]
    pub fn get<'h>(&self, handle: &'h OpenFile<F>) -> Option<&'h F> {
        Shared::is_same(&self.volume, &handle.volume).then_some(&*handle.file)
    }

    /// Calls `visit` with each file, and with whether it has a handle. `visit`
    /// must be short, because other threads wait for it.
    pub fn for_each(&self, mut visit: impl FnMut(&F, bool)) {
        for file in self.files.lock().iter() {
            visit(file, !Shared::is_only_owner(file));
        }
    }

    /// Keeps the files for which `keep` is true. It gets each file, and whether
    /// the file has a handle. It can use the device, because nobody else can have
    /// the list now.
    pub fn retain(&mut self, mut keep: impl FnMut(&F, bool) -> bool) {
        self.files
            .get_mut()
            .retain(|file| keep(file, !Shared::is_only_owner(file)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(files: &OpenFiles<u32>, number: u32) -> OpenFile<u32> {
        let file = Shared::try_new(number).expect("memory");
        let is_same = |file: &u32| *file == number;
        files.open(file, is_same, |file| *file == 7).expect("open")
    }

    #[test]
    fn two_handles_of_a_file_share_its_state() {
        let files = OpenFiles::new().expect("memory");
        let (first, second) = (open(&files, 1), open(&files, 1));
        let pointers = [&first, &second].map(|file| files.get(file).expect("own"));
        assert!(core::ptr::eq(pointers[0], pointers[1]));
        let other = OpenFiles::new().expect("memory");
        assert!(other.get(&first).is_none());
        assert!(files.owner().get(&first).is_some());
        assert!(other.owner().get(&first).is_none());
    }

    #[test]
    fn a_file_without_a_handle_goes_unless_it_must_stay() {
        let mut files = OpenFiles::new().expect("memory");
        let kept = open(&files, 1);
        drop((open(&files, 2), open(&files, 7)));
        let _three = open(&files, 3);
        let mut seen = Vec::new();
        files.for_each(|&file, is_open| seen.push((file, is_open)));
        assert_eq!(seen, [(1, true), (7, false), (3, true)]);
        files.retain(|_, is_open| is_open);
        drop(kept);
        files.for_each(|&file, _| assert_ne!(file, 7));
    }
}
