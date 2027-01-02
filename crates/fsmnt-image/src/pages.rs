//! The parts of the tables of an image that are in memory, with their changes.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_zeroed};
use spin::Mutex;

use crate::ImageError;
use crate::util::{BitOrder, bit_run, set_bits, to_u64};

/// The number of pages that stay in memory. Only changes can need more.
pub(crate) const LIMIT: usize = 1024;

/// A cache for the tables and the sector bitmaps of one file.
///
/// A change stays in memory until [`changed`](Self::changed) gives it to the code
/// that stores it. No request holds the lock while it waits for the file.
pub(crate) struct Pages {
    page_length: usize,
    state: Mutex<State>,
}

struct State {
    /// Sorted by their start.
    pages: Vec<Page>,
    changed: usize,
    /// Counts the pages that left the memory.
    removals: u64,
    /// The next page that can leave.
    hand: usize,
}

struct Page {
    /// Where the page starts in the file.
    start: u64,
    bytes: Vec<u8>,
    /// Counts the changes of the page.
    version: u64,
    /// The version that the file has.
    stored: u64,
    was_used: bool,
}

/// A copy of a changed page.
pub(crate) struct ChangedPage {
    pub(crate) start: u64,
    pub(crate) bytes: Vec<u8>,
    version: u64,
}

impl Pages {
    pub(crate) const fn new(page_length: usize) -> Self {
        Self {
            page_length,
            state: Mutex::new(State {
                pages: Vec::new(),
                changed: 0,
                removals: 0,
                hand: 0,
            }),
        }
    }

    /// Returns the start of the page with `offset`, and the place in the page.
    pub(crate) fn locate(&self, offset: u64) -> (u64, usize) {
        let inside = offset % to_u64(self.page_length);
        let place = usize::try_from(inside).expect("a page fits the memory");
        (offset - inside, place)
    }

    /// Lends the page that starts at `start` to `work`. `load` reads it from the
    /// file.
    pub(crate) fn with<T>(
        &self,
        start: u64,
        load: impl Fn(u64, &mut [u8]) -> Result<(), ImageError>,
        work: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, ImageError> {
        self.visit(start, load, |page| work(&page.bytes))
    }

    /// Lends a page to `work` for a change.
    pub(crate) fn change<T>(
        &self,
        start: u64,
        load: impl Fn(u64, &mut [u8]) -> Result<(), ImageError>,
        work: impl FnOnce(&mut [u8]) -> T,
    ) -> Result<T, ImageError> {
        self.visit(start, load, |page| {
            page.version += 1;
            work(&mut page.bytes)
        })
    }

    fn visit<T>(
        &self,
        start: u64,
        load: impl Fn(u64, &mut [u8]) -> Result<(), ImageError>,
        work: impl FnOnce(&mut Page) -> T,
    ) -> Result<T, ImageError> {
        let mut loaded: Option<(Vec<u8>, u64)> = None;
        loop {
            let removals = {
                let mut state = self.state.lock();
                let index = match state.find(start) {
                    Ok(index) => Some(index),
                    Err(index) => match loaded.take() {
                        // A page that left since the read could have had a change.
                        Some((bytes, removals)) if removals == state.removals => {
                            Some(state.insert(index, start, bytes)?)
                        }
                        _ => None,
                    },
                };
                if let Some(index) = index {
                    return Ok(state.use_page(index, work));
                }
                state.removals
            };
            let mut bytes = try_zeroed(self.page_length)?;
            load(start, &mut bytes)?;
            loaded = Some((bytes, removals));
        }
    }

    /// Puts a page with new content into the cache, without a look at the file.
    pub(crate) fn replace(&self, start: u64, fill: u8) -> Result<(), ImageError> {
        let mut bytes = try_zeroed(self.page_length)?;
        bytes.fill(fill);
        let mut state = self.state.lock();
        let index = match state.find(start) {
            Ok(index) => {
                core::mem::swap(&mut state.pages[index].bytes, &mut bytes);
                index
            }
            Err(index) => state.insert(index, start, bytes)?,
        };
        state.use_page(index, |page| page.version += 1);
        Ok(())
    }

    /// Returns the number of pages with a change.
    pub(crate) fn changed_count(&self) -> usize {
        self.state.lock().changed
    }

    /// Copies each page that has a change now.
    pub(crate) fn changed(&self) -> Result<Vec<ChangedPage>, ImageError> {
        let mut changed = Vec::new();
        let mut next = 0;
        loop {
            let mut bytes = try_zeroed(self.page_length)?;
            let copy = {
                let state = self.state.lock();
                let first = state.pages.partition_point(|page| page.start < next);
                let page = state.pages[first..].iter().find(|page| page.is_changed());
                page.map(|page| {
                    bytes.copy_from_slice(&page.bytes);
                    (page.start, page.version)
                })
            };
            let Some((start, version)) = copy else {
                return Ok(changed);
            };
            next = start + 1;
            let page = ChangedPage {
                start,
                bytes,
                version,
            };
            try_push(&mut changed, page)?;
        }
    }

    /// Records that the file has these pages.
    pub(crate) fn mark_stored(&self, stored: &[ChangedPage]) {
        for copy in stored {
            let mut state = self.state.lock();
            // A page with a change never leaves.
            let index = state.find(copy.start).expect("a changed page stays");
            state.use_page(index, |page| page.stored = copy.version);
        }
    }

    /// Returns whether a sector is set in the bitmap that starts at `map`, and how
    /// many of `count` sectors have the same answer.
    pub(crate) fn bit_run(
        &self,
        load: impl Fn(u64, &mut [u8]) -> Result<(), ImageError>,
        map: u64,
        sectors: (u64, u64),
        order: BitOrder,
    ) -> Result<(bool, u64), ImageError> {
        let (first, count) = sectors;
        let mut answer = None;
        let mut done = 0;
        while done < count {
            let (start, bit, length) = self.locate_bits(map, first + done, count - done);
            let (is_set, run) =
                self.with(start, &load, |bytes| bit_run(bytes, bit, length, order))?;
            if answer.is_some_and(|answer| answer != is_set) {
                break;
            }
            answer = Some(is_set);
            done += to_u64(run);
            if run < length {
                break;
            }
        }
        Ok((answer.unwrap_or_default(), done))
    }

    /// Sets the bits of `count` sectors.
    pub(crate) fn set_bits(
        &self,
        load: impl Fn(u64, &mut [u8]) -> Result<(), ImageError>,
        map: u64,
        sectors: (u64, u64),
        order: BitOrder,
    ) -> Result<(), ImageError> {
        let (first, count) = sectors;
        let mut done = 0;
        while done < count {
            let (start, bit, length) = self.locate_bits(map, first + done, count - done);
            self.change(start, &load, |bytes| set_bits(bytes, bit, length, order))?;
            done += to_u64(length);
        }
        Ok(())
    }

    /// Returns the page of a bit, the place in the page, and how many of `count`
    /// bits are in that page.
    fn locate_bits(&self, map: u64, first: u64, count: u64) -> (u64, usize, usize) {
        let (start, byte) = self.locate(map + first / 8);
        let bit = byte * 8 + usize::from((first % 8).to_le_bytes()[0]);
        let left = self.page_length * 8 - bit;
        let length = usize::try_from(count).map_or(left, |count| count.min(left));
        (start, bit, length)
    }
}

impl State {
    fn find(&self, start: u64) -> Result<usize, usize> {
        self.pages.binary_search_by_key(&start, |page| page.start)
    }

    /// Adds a page that is not there. `index` is its place.
    fn insert(
        &mut self,
        mut index: usize,
        start: u64,
        bytes: Vec<u8>,
    ) -> Result<usize, ImageError> {
        if self.pages.len() >= LIMIT
            && let Some(removed) = self.remove_one()
            && removed < index
        {
            index -= 1;
        }
        self.pages
            .try_reserve(1)
            .map_err(|_| ImageError::OutOfMemory)?;
        let page = Page {
            start,
            bytes,
            version: 0,
            stored: 0,
            was_used: false,
        };
        self.pages.insert(index, page);
        Ok(index)
    }

    /// Removes a page without a change that no request used for some time.
    fn remove_one(&mut self) -> Option<usize> {
        for _ in 0..2 * self.pages.len() {
            self.hand = (self.hand + 1) % self.pages.len();
            let page = &mut self.pages[self.hand];
            if !page.is_changed() && !core::mem::take(&mut page.was_used) {
                self.pages.remove(self.hand);
                self.removals += 1;
                return Some(self.hand);
            }
        }
        None
    }

    fn use_page<T>(&mut self, index: usize, work: impl FnOnce(&mut Page) -> T) -> T {
        let page = &mut self.pages[index];
        let was_changed = page.is_changed();
        page.was_used = true;
        let result = work(page);
        match (was_changed, page.is_changed()) {
            (false, true) => self.changed += 1,
            (true, false) => self.changed -= 1,
            _ => {}
        }
        result
    }
}

impl Page {
    fn is_changed(&self) -> bool {
        self.version != self.stored
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[expect(clippy::unnecessary_wraps, reason = "the cache needs this signature")]
    fn nothing(_start: u64, _bytes: &mut [u8]) -> Result<(), ImageError> {
        Ok(())
    }

    #[test]
    fn a_change_stays_until_the_file_has_it() {
        let pages = Pages::new(4);
        pages
            .change(8, nothing, |bytes| bytes[1] = 7)
            .expect("change");
        let copies = pages.changed().expect("copies");
        assert_eq!((copies[0].start, &copies[0].bytes), (8, &vec![0, 7, 0, 0]));
        // This change comes too late for the copy.
        pages
            .change(8, nothing, |bytes| bytes[2] = 8)
            .expect("change");
        pages.mark_stored(&copies);
        assert_eq!(pages.changed_count(), 1);

        for start in 3..2 * to_u64(LIMIT) {
            pages.with(4 * start, nothing, |_| ()).expect("read");
        }
        assert_eq!(pages.state.lock().pages.len(), LIMIT);
        let bytes = pages.with(8, nothing, <[u8]>::to_vec).expect("read");
        assert_eq!(bytes, [0, 7, 8, 0]);
        pages.mark_stored(&pages.changed().expect("copies"));
        assert_eq!(pages.changed_count(), 0);
    }

    #[test]
    fn an_old_read_does_not_replace_a_page_that_left() {
        let pages = Pages::new(4);
        let is_first = core::cell::Cell::new(true);
        let load = |_, bytes: &mut [u8]| {
            bytes.fill(1);
            if is_first.replace(false) {
                // Meanwhile, others change the page, store it and remove it.
                bytes.fill(0);
                pages.change(0, nothing, |bytes| bytes.fill(1))?;
                pages.mark_stored(&pages.changed()?);
                let mut state = pages.state.lock();
                while state.remove_one().is_none() {}
            }
            Ok(())
        };
        assert_eq!(pages.with(0, load, |bytes| bytes[0]).expect("read"), 1);
    }

    #[test]
    fn a_run_of_bits_goes_over_pages() {
        let pages = Pages::new(4);
        for order in [BitOrder::HighFirst, BitOrder::LowFirst] {
            let map = if order == BitOrder::LowFirst { 64 } else { 0 };
            pages.set_bits(nothing, map, (30, 41), order).expect("set");
            for (sectors, expected) in [
                ((0, 100), (false, 30)),
                ((30, 100), (true, 41)),
                ((35, 10), (true, 10)),
                ((71, 9), (false, 9)),
            ] {
                let run = pages.bit_run(nothing, map, sectors, order).expect("run");
                assert_eq!(run, expected, "{sectors:?}");
            }
        }
    }
}
