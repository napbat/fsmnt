//! An allocation bitmap of the volume: one for the clusters, and one for the
//! file records.
//!
//! A change first collects what it takes and releases. The bitmap on the volume
//! gets the taken bits before the structures that use them, and the released
//! bits after the structures that used them.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::{try_push, try_zeroed};

use super::bytes::{narrow, wide};
use super::runs::Runs;
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};

/// The bytes of the bitmap in memory.
const WINDOW: usize = 16 * 1024;
const WINDOW_BITS: u64 = 8 * 16 * 1024;
/// A write changes whole sectors of this size.
const SECTOR: usize = 512;
/// After this number of windows with a free bit, a search takes the longest
/// range that it knows.
const SEARCHED_WINDOWS: usize = 8;

#[derive(Debug)]
pub(super) struct Bitmap {
    /// The clusters of the bitmap itself.
    runs: Runs,
    cluster_size: u64,
    bits: u64,
    /// The first bit that a change can take.
    floor: u64,
    window: Vec<u8>,
    /// The number of the window in memory.
    loaded: Option<u64>,
    /// The free bits of each window, without the changes that are not stored.
    free: Vec<u32>,
    taken: Vec<Range<u64>>,
    /// What writes of data will take, each with the number of its reservation.
    /// An operation that fails does not change them.
    reserved: Vec<(u64, Range<u64>)>,
    next_reservation: u64,
    released: Vec<Range<u64>>,
}

fn count(range: &Range<u64>) -> u64 {
    range.end - range.start
}

/// Calls `visit` with each byte that `range` touches, and with its mask.
fn for_bytes(range: Range<u64>, mut visit: impl FnMut(usize, u8)) {
    let mut bit = range.start;
    while bit < range.end {
        let end = range.end.min(bit / 8 * 8 + 8);
        let ones = 0xFF_u8 >> (8 - (end - bit));
        let byte = usize::try_from(bit / 8).expect("the window fits memory");
        visit(byte, ones << (bit % 8));
        bit = end;
    }
}

impl Bitmap {
    /// Counts the free bits. The bitmap must have a byte for each of them.
    pub(super) fn open<T: Read + Seek>(
        fs: &mut T,
        runs: Runs,
        cluster_size: u64,
        bits: u64,
        floor: u64,
    ) -> Result<Self> {
        let mut bitmap = Self {
            runs,
            cluster_size,
            bits,
            floor,
            window: try_zeroed(WINDOW)?,
            loaded: None,
            free: Vec::new(),
            taken: Vec::new(),
            reserved: Vec::new(),
            next_reservation: 0,
            released: Vec::new(),
        };
        bitmap.count_free(fs)?;
        Ok(bitmap)
    }

    /// Forgets all changes that are not stored, and counts the free bits again.
    pub(super) fn count_free<T: Read + Seek>(&mut self, fs: &mut T) -> Result<()> {
        self.roll_back();
        let windows = self.bits.div_ceil(WINDOW_BITS);
        self.free.clear();
        self.free.try_reserve(narrow(windows)?)?;
        for window in 0..windows {
            self.load(fs, window)?;
            // The bits after the end stay as they are, and they do not count.
            let bits = (self.bits - window * WINDOW_BITS).min(WINDOW_BITS);
            let mut free = 0;
            for_bytes(0..bits, |byte, mask| {
                free += (!self.window[byte] & mask).count_ones();
            });
            self.free.push(free);
        }
        Ok(())
    }

    /// Changes the size of the bitmap after its structures are on the volume.
    pub(super) fn grow(&mut self, runs: Runs, bits: u64) -> Result<()> {
        let windows = narrow(bits.div_ceil(WINDOW_BITS))?;
        self.free
            .try_reserve(windows.saturating_sub(self.free.len()))?;
        let old = self.bits;
        self.bits = bits;
        self.runs = runs;
        self.loaded = None;
        self.free.resize(windows, 0);
        for (window, free) in (0..).zip(&mut self.free) {
            let start = old.max(window * WINDOW_BITS);
            let end = bits.min((window + 1) * WINDOW_BITS);
            *free += u32::try_from(end.saturating_sub(start)).expect("a window has 131072 bits");
        }
        Ok(())
    }

    /// Takes a [`grow`](Self::grow) back that is not on the volume.
    pub(super) fn shrink(&mut self, runs: Runs, bits: u64) {
        for (window, free) in (0..).zip(&mut self.free) {
            let start = bits.max(window * WINDOW_BITS);
            let end = self.bits.min((window + 1) * WINDOW_BITS);
            let added = u32::try_from(end.saturating_sub(start)).expect("a window has 131072 bits");
            *free = free.saturating_sub(added);
        }
        self.bits = bits;
        self.runs = runs;
        self.loaded = None;
        let windows = usize::try_from(bits.div_ceil(WINDOW_BITS)).unwrap_or(usize::MAX);
        self.free.truncate(windows);
    }

    pub(super) const fn bits(&self) -> u64 {
        self.bits
    }

    /// The bits that a change can still take.
    pub(super) fn available(&self) -> u64 {
        let free: u64 = self.free.iter().map(|free| u64::from(*free)).sum();
        let taken: u64 = self.taken.iter().map(count).sum();
        let reserved: u64 = self.reserved.iter().map(|(_, range)| count(range)).sum();
        free.saturating_sub(taken + reserved)
    }

    /// Keeps all that the operation took for a later one, and returns the number
    /// of the reservation.
    pub(super) fn reserve_taken(&mut self) -> Result<u64> {
        self.reserved.try_reserve(self.taken.len())?;
        let number = self.next_reservation;
        self.next_reservation += 1;
        // The bitmap on the volume must not get the bits with another change.
        for range in self.taken.drain(..) {
            if let Some(window) = self.loaded {
                mark(&mut self.window, window * WINDOW_BITS, &range, false);
            }
            self.reserved.push((number, range));
        }
        Ok(number)
    }

    /// Takes all that a reservation has. If the operation fails, it is free.
    pub(super) fn claim(&mut self, number: u64) -> Result<()> {
        self.taken.try_reserve(self.reserved.len())?;
        let mine = self.reserved.iter().filter(|(owner, _)| *owner == number);
        for (_, range) in mine {
            if let Some(window) = self.loaded {
                mark(&mut self.window, window * WINDOW_BITS, range, true);
            }
            self.taken.push(range.clone());
        }
        self.give_back(number);
        Ok(())
    }

    /// Frees all that a reservation has.
    pub(super) fn give_back(&mut self, number: u64) {
        self.reserved.retain(|(owner, _)| *owner != number);
    }

    /// The end of the reservation that has `bit`, or else the start of the next
    /// one.
    fn reserved_at(&self, bit: u64) -> Result<u64, u64> {
        let mut next = u64::MAX;
        for (_, range) in &self.reserved {
            if range.contains(&bit) {
                return Err(range.end);
            }
            if range.start > bit {
                next = next.min(range.start);
            }
        }
        Ok(next)
    }

    fn load<T: Read + Seek>(&mut self, fs: &mut T, window: u64) -> Result<()> {
        if self.loaded == Some(window) {
            return Ok(());
        }
        self.loaded = None;
        let start = window * WINDOW_BITS;
        let bits = narrow((self.bits - start).min(WINDOW_BITS))?;
        let bytes = bits.div_ceil(8);
        self.runs
            .read(fs, self.cluster_size, start / 8, &mut self.window[..bytes])?;
        self.window[bytes..].fill(0xFF);
        for range in &self.taken {
            mark(&mut self.window, start, range, true);
        }
        self.loaded = Some(window);
        Ok(())
    }

    /// Takes the longest useful range of at most `want` free bits, and returns
    /// it. It starts at `hint`, if this bit is free.
    ///
    /// The length of the range is a multiple of `unit`. No bit of `avoid` is in
    /// it while there are others.
    pub(super) fn take<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        hint: u64,
        want: u64,
        unit: u64,
        avoid: &Range<u64>,
    ) -> Result<Range<u64>> {
        let hint = if hint < self.bits { hint } else { 0 };
        let found = match self.search(fs, hint, want, unit, avoid)? {
            Some(found) => Some(found),
            None if count(avoid) > 0 => self.search(fs, hint, want, unit, &(0..0))?,
            None => None,
        };
        let found = found.ok_or(NtfsError::DiskFull)?;
        match self.taken.last_mut().filter(|last| last.end == found.start) {
            Some(last) => last.end = found.end,
            None => try_push(&mut self.taken, found.clone())?,
        }
        if let Some(window) = self.loaded {
            mark(&mut self.window, window * WINDOW_BITS, &found, true);
        }
        Ok(found)
    }

    /// Whether an operation can take `bit`.
    pub(super) fn is_free<T: Read + Seek>(&mut self, fs: &mut T, bit: u64) -> Result<bool> {
        if bit < self.floor || bit >= self.bits || self.reserved_at(bit).is_err() {
            return Ok(false);
        }
        self.load(fs, bit / WINDOW_BITS)?;
        let bit = bit % WINDOW_BITS;
        Ok(self.window[narrow(bit / 8)?] >> (bit % 8) & 1 == 0)
    }

    fn search<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        hint: u64,
        want: u64,
        unit: u64,
        avoid: &Range<u64>,
    ) -> Result<Option<Range<u64>>> {
        let windows = self.bits.div_ceil(WINDOW_BITS);
        let first = hint / WINDOW_BITS;
        let mut best = None::<Range<u64>>;
        let mut searched = 0;
        // The first window comes again at the end, for the bits before `hint`.
        for step in 0..=windows {
            let window = (first + step) % windows;
            if self.free[narrow(window)?] == 0 {
                continue;
            }
            self.load(fs, window)?;
            let start = window * WINDOW_BITS;
            let mut bit = if step == 0 { hint } else { start }.max(self.floor);
            let end = self.bits.min(start + WINDOW_BITS);
            while bit < end {
                if avoid.contains(&bit) {
                    bit = avoid.end;
                    continue;
                }
                let free = self.next(bit - start, false) + start;
                if free >= end {
                    break;
                }
                if avoid.contains(&free) {
                    bit = avoid.end;
                    continue;
                }
                let next = match self.reserved_at(free) {
                    Ok(next) => next,
                    Err(after) => {
                        bit = after;
                        continue;
                    }
                };
                let mut stop = (self.next(free - start, true) + start).min(end).min(next);
                if free < avoid.start && count(avoid) > 0 {
                    stop = stop.min(avoid.start);
                }
                let length = (stop - free).min(want) / unit * unit;
                let is_at_hint = step == 0 && free == hint && length > 0;
                if length == want || is_at_hint {
                    return Ok(Some(free..free + length));
                }
                if length > best.as_ref().map_or(0, count) {
                    best = Some(free..free + length);
                }
                bit = stop;
            }
            searched += 1;
            if searched >= SEARCHED_WINDOWS && best.is_some() {
                break;
            }
        }
        Ok(best)
    }

    /// The first bit from `bit` in the window that is `set`, or the end.
    fn next(&self, bit: u64, set: bool) -> u64 {
        let skipped = if set { 0x00 } else { 0xFF };
        let mut at = usize::try_from(bit / 8).expect("the window fits memory");
        let mut shift = u32::try_from(bit % 8).expect("a byte has eight bits");
        while let Some(&byte) = self.window.get(at) {
            let wanted = (byte ^ skipped) >> shift << shift;
            if wanted != 0 {
                return 8 * wide(at) + u64::from(wanted.trailing_zeros());
            }
            shift = 0;
            at += 1;
            // Most parts of a bitmap are full or empty.
            let equal = self.window[at..].iter();
            at += equal.take_while(|byte| **byte == skipped).count();
        }
        WINDOW_BITS
    }

    /// Releases bits at the end of the change.
    pub(super) fn release(&mut self, range: Range<u64>) -> Result<()> {
        Ok(try_push(&mut self.released, range)?)
    }

    /// Stores the taken bits.
    pub(super) fn store_taken<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        for index in 0..self.taken.len() {
            self.store(fs, self.taken[index].clone(), true)?;
        }
        self.taken.clear();
        Ok(())
    }

    /// Stores the released bits. Call this after [`store_taken`](Self::store_taken).
    pub(super) fn store_released<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        for index in 0..self.released.len() {
            self.store(fs, self.released[index].clone(), false)?;
        }
        self.released.clear();
        Ok(())
    }

    fn store<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        range: Range<u64>,
        taken: bool,
    ) -> Result<()> {
        let mut start = range.start;
        while start < range.end {
            let window = start / WINDOW_BITS;
            let end = range.end.min((window + 1) * WINDOW_BITS);
            self.load(fs, window)?;
            let base = window * WINDOW_BITS;
            mark(&mut self.window, base, &(start..end), taken);
            let first = narrow((start - base) / 8)? / SECTOR * SECTOR;
            let bytes = narrow((self.bits - base).min(WINDOW_BITS).div_ceil(8))?;
            let last = narrow((end - base).div_ceil(8))?.next_multiple_of(SECTOR);
            let last = last.min(bytes);
            self.runs.write(
                fs,
                self.cluster_size,
                base / 8 + wide(first),
                &self.window[first..last],
            )?;
            let changed = u32::try_from(end - start).expect("a window has 131072 bits");
            let free = &mut self.free[narrow(window)?];
            *free = if taken {
                free.saturating_sub(changed)
            } else {
                free.saturating_add(changed)
            };
            start = end;
        }
        Ok(())
    }

    pub(super) fn roll_back(&mut self) {
        if !self.taken.is_empty() {
            self.loaded = None;
        }
        self.taken.clear();
        self.released.clear();
    }
}

/// Changes the bits of `range` that are in the window from the bit `base`.
fn mark(window: &mut [u8], base: u64, range: &Range<u64>, set: bool) {
    let start = range.start.max(base);
    let end = range.end.min(base + WINDOW_BITS);
    if start < end {
        for_bytes(start - base..end - base, |byte, mask| {
            if set {
                window[byte] |= mask;
            } else {
                window[byte] &= !mask;
            }
        });
    }
}
