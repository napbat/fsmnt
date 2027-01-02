//! The free space of a volume: its block groups, and who still uses an extent.
//!
//! Each group has a map in memory with one bit for each free sector. A group reads
//! its map at the first allocation.
//!
//! An extent that the last commit uses must stay until the next commit is complete.
//! An extent with data must also stay until each request that found its address is
//! done, because such a request uses the address without the lock of the metadata.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::memory::try_push;
use fsmnt_parser_core::sync::{Lock, LockRank, Locks, SharedGuard};

use super::BtrfsSpace;
use super::device::{Blocks, Chunk, Geometry, STRIPE};
use super::free_space::SpaceChange;
use super::state::{Change, GroupValues, Metadata, Missing, Undo, View};
use crate::chunk::content;
use crate::{BtrfsError, Result, SUPERBLOCK_MIRROR_OFFSETS};

/// Bytes that are next to each other in the logical address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Extent {
    pub(super) logical: u64,
    pub(super) length: u64,
}

impl Extent {
    pub(super) const fn end(&self) -> u64 {
        self.logical + self.length
    }
}

/// The free sectors of a group.
pub(super) struct FreeMap {
    words: Vec<u64>,
    bits: usize,
}

impl FreeMap {
    /// Makes a map without free sectors.
    pub(super) fn new(bits: usize) -> Result<Self> {
        let mut words = Vec::new();
        words.try_reserve_exact(bits.div_ceil(64))?;
        words.resize(bits.div_ceil(64), 0);
        Ok(Self { words, bits })
    }

    fn for_each_word(&mut self, first: usize, count: usize, edit: impl Fn(&mut u64, u64)) {
        let (mut bit, end) = (first, first + count);
        while bit < end {
            let inside = bit % 64;
            let length = (64 - inside).min(end - bit);
            let mask = (u64::MAX >> (64 - length)) << inside;
            edit(&mut self.words[bit / 64], mask);
            bit += length;
        }
    }

    pub(super) fn set(&mut self, first: usize, count: usize) {
        self.for_each_word(first, count, |word, mask| *word |= mask);
    }

    pub(super) fn clear(&mut self, first: usize, count: usize) {
        self.for_each_word(first, count, |word, mask| *word &= !mask);
    }

    /// Finds the first bit from `bit` that is free, or else one that is not free.
    fn next(&self, bit: usize, free: bool) -> usize {
        if bit >= self.bits {
            return self.bits;
        }
        let flip = if free { 0 } else { u64::MAX };
        let mut index = bit / 64;
        let mut word = (self.words[index] ^ flip) & (u64::MAX << (bit % 64));
        while word == 0 {
            index += 1;
            if index == self.words.len() {
                return self.bits;
            }
            word = self.words[index] ^ flip;
        }
        (index * 64 + word.trailing_zeros() as usize).min(self.bits)
    }

    fn count(&self) -> usize {
        self.words
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }

    /// Looks for `wanted` free bits from `first` to `end`. Returns the largest run that
    /// it found, with at most `wanted` bits. The sum of the start of a run and `shift`
    /// is a multiple of `align`.
    fn find(
        &self,
        first: usize,
        end: usize,
        wanted: usize,
        align: (usize, usize),
    ) -> (usize, usize) {
        let (align, shift) = align;
        let mut best = (0, 0);
        let mut bit = first;
        while bit < end {
            let start = self.next(bit, true);
            if start >= end {
                break;
            }
            let run_end = self.next(start, false);
            let start = (start + shift).next_multiple_of(align) - shift;
            if start < run_end {
                let length = (run_end - start).min(wanted);
                if length > best.1 {
                    best = (start, length);
                }
                if length == wanted {
                    break;
                }
            }
            bit = run_end;
        }
        best
    }
}

/// What the free-space tree has for a group.
#[derive(Clone, Copy, Debug)]
pub(super) struct FreeSpaceInfo {
    pub(super) extents: u32,
    pub(super) uses_bitmaps: bool,
}

/// A block group: the space of one chunk.
pub(super) struct Group {
    pub(super) logical: u64,
    pub(super) length: u64,
    pub(super) flags: u64,
    /// The bytes of the extents in the extent tree.
    pub(super) used: u64,
    /// The bytes that an allocation can take.
    pub(super) free: u64,
    pub(super) map: Option<FreeMap>,
    /// The first bit for the next search.
    cursor: usize,
    /// Whether the item of the group is older than this.
    pub(super) is_dirty: bool,
    pub(super) tree: Option<FreeSpaceInfo>,
    sector: u64,
}

impl Group {
    /// Makes a group without extents.
    pub(super) fn new(geometry: &Geometry, chunk: &Chunk) -> Self {
        let mut reserved = 0;
        visit_reserved(chunk, &mut |extent| reserved += extent.length);
        Self {
            logical: chunk.logical,
            length: chunk.length,
            flags: chunk.flags,
            used: 0,
            free: chunk.length.saturating_sub(reserved),
            map: None,
            cursor: 0,
            is_dirty: false,
            tree: None,
            sector: geometry.sector(),
        }
    }

    /// Notes the extents that the group has already.
    pub(super) fn use_bytes(&mut self, used: u64) {
        self.used = used;
        self.free = self.free.saturating_sub(used);
    }

    pub(super) const fn end(&self) -> u64 {
        self.logical + self.length
    }

    pub(super) fn bits(&self) -> Result<usize> {
        usize::try_from(self.length / self.sector).map_err(|_| BtrfsError::IntegerOverflow)
    }

    pub(super) fn values(&self) -> GroupValues {
        GroupValues {
            used: self.used,
            is_dirty: self.is_dirty,
            extents: self.tree.map(|tree| tree.extents),
        }
    }

    pub(super) fn set_values(&mut self, values: GroupValues) {
        self.used = values.used;
        self.is_dirty = values.is_dirty;
        if let (Some(tree), Some(extents)) = (&mut self.tree, values.extents) {
            tree.extents = extents;
        }
    }

    /// The bits of an extent in the map: the first one and the count.
    pub(super) fn bits_of(&self, extent: Extent) -> (usize, usize) {
        let bit = |bytes: u64| usize::try_from(bytes / self.sector).unwrap_or(usize::MAX);
        (bit(extent.logical - self.logical), bit(extent.length))
    }

    /// Returns the part of an extent that is in the group.
    pub(super) fn part_of(&self, extent: Extent) -> Option<Extent> {
        let start = extent.logical.max(self.logical);
        let end = extent.end().min(self.end());
        (start < end).then(|| Extent {
            logical: start,
            length: end - start,
        })
    }

    /// Sets the map, and the free space that it has.
    pub(super) fn set_map(&mut self, map: FreeMap) {
        self.free = map.count() as u64 * self.sector;
        self.map = Some(map);
    }

    /// Finds free space near `goal`, or after the last allocation.
    fn find(&self, wanted: u64, align: u64, goal: Option<u64>) -> Option<Extent> {
        let map = self.map.as_ref()?;
        let bits = |bytes: u64| usize::try_from(bytes / self.sector).unwrap_or(usize::MAX);
        // An address, not its distance to the start of the group, has the alignment.
        let align = (bits(align), bits(self.logical % align));
        let goal = goal
            .filter(|goal| (self.logical..self.end()).contains(goal))
            .map(|goal| bits(goal - self.logical));
        let wanted = bits(wanted);
        let start = goal.unwrap_or(self.cursor).min(map.bits);
        let mut best = (0, 0);
        if goal.is_some() {
            // Data after other data of the same file needs no search for more space.
            let length = (map.next(start, false) - start).min(wanted);
            if length > 0 && (length == wanted || length >= 16) {
                best = (start, length);
            }
        }
        for (first, end) in [(start, map.bits), (0, start)] {
            if best.1 == 0 || goal.is_none() && best.1 < wanted {
                let found = map.find(first, end, wanted, align);
                if found.1 > best.1 {
                    best = found;
                }
            }
        }
        let bytes = |bits: usize| bits as u64 * self.sector;
        (best.1 > 0).then(|| Extent {
            logical: self.logical + bytes(best.0),
            length: bytes(best.1),
        })
    }
}

/// Calls `visit` with each part of a chunk that a superblock of a device has. Linux
/// keeps a whole stripe free there.
pub(super) fn visit_reserved(chunk: &Chunk, visit: &mut dyn FnMut(Extent)) {
    let (width, copies) = (chunk.width() as u64, chunk.copies());
    for (index, stripe) in chunk.stripes.iter().enumerate() {
        let [first, second, third] = SUPERBLOCK_MIRROR_OFFSETS;
        // Nothing but the boot loader is before the first superblock.
        for (start, end) in [
            (0, first + STRIPE),
            (second, second + STRIPE),
            (third, third + STRIPE),
        ] {
            let start = start.max(stripe.offset) - stripe.offset;
            let end = end.saturating_sub(stripe.offset).min(chunk.stripe_length());
            let mut relative = start;
            while relative < end {
                let inside = relative % STRIPE;
                let length = (STRIPE - inside).min(end - relative);
                let row = relative / STRIPE * width + (index / copies) as u64;
                let logical = if width == 1 {
                    chunk.logical + relative
                } else {
                    chunk.logical + row * STRIPE + inside
                };
                let extent = Extent { logical, length };
                // The copies on one device can be at different addresses, and the
                // copies on several devices at the same one.
                let is_first = !chunk.stripes[..index]
                    .iter()
                    .enumerate()
                    .any(|(other, stripe)| {
                        other / copies == index / copies && is_reserved(stripe.offset + relative)
                    });
                if is_first {
                    visit(extent);
                }
                relative += length;
            }
        }
    }
}

fn is_reserved(physical: u64) -> bool {
    let [first, second, third] = SUPERBLOCK_MIRROR_OFFSETS;
    physical < first + STRIPE
        || (second..second + STRIPE).contains(&physical)
        || (third..third + STRIPE).contains(&physical)
}

/// The requests that use addresses of data without the lock of the metadata.
///
/// There are two phases. A request belongs to the one that it begins in. When the other
/// one has no request, all requests from before this phase are done.
///
/// Each phase has a count, which needs no wait, and a lock that its requests share. A
/// thread that needs the space of old requests takes the lock of their phase alone.
pub(super) struct Users {
    phases: [Phase; 2],
    /// The phase of [`Space`], for a request that does not have the metadata yet.
    present: AtomicUsize,
}

struct Phase {
    count: AtomicUsize,
    lock: Lock<()>,
}

/// A request that begins. It does not have the lock of the metadata yet.
pub(super) struct Entry<'a> {
    phase: &'a Phase,
    number: usize,
    lock: SharedGuard<'a, ()>,
}

/// A request that can use the addresses that it found.
pub(super) struct UseGuard<'a> {
    /// Before the lock: who gets the lock alone must see the count without this request.
    _count: Counted<'a>,
    _lock: SharedGuard<'a, ()>,
}

struct Counted<'a>(&'a AtomicUsize);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Users {
    pub(super) fn new(locks: Locks) -> Result<Self> {
        let phase = || -> Result<Phase> {
            Ok(Phase {
                count: AtomicUsize::new(0),
                lock: Lock::new(locks, LockRank::FileGrowth, ())?,
            })
        };
        Ok(Self {
            phases: [phase()?, phase()?],
            present: AtomicUsize::new(0),
        })
    }

    /// Begins a request. The next step is the lock of the metadata, and then
    /// [`Entry::enter`].
    pub(super) fn begin(&self) -> Entry<'_> {
        let number = self.present.load(Ordering::Acquire);
        let phase = &self.phases[number];
        Entry {
            phase,
            number,
            lock: phase.lock.share(),
        }
    }

    fn is_idle(&self, phase: usize) -> bool {
        self.phases[phase].count.load(Ordering::Acquire) == 0
    }

    /// Waits for the requests of a phase. The caller has no lock but that of a file.
    pub(super) fn wait(&self, phase: usize) {
        drop(self.phases[phase].lock.lock());
    }
}

impl<'a> Entry<'a> {
    /// Protects the addresses that the request finds while it has the lock of the
    /// metadata now. Returns `None` if another phase began, and the request must begin
    /// again.
    pub(super) fn enter(self, space: &Space) -> Option<UseGuard<'a>> {
        if self.number != space.phase {
            return None;
        }
        self.phase.count.fetch_add(1, Ordering::AcqRel);
        Some(UseGuard {
            _count: Counted(&self.phase.count),
            _lock: self.lock,
        })
    }
}

pub(super) struct Space {
    /// Sorted by the address.
    pub(super) groups: Vec<Group>,
    /// The sum of the free bytes of the groups for tree blocks.
    metadata_free: u64,
    /// Extents that the running commit made free, which the last commit uses.
    pub(super) pinned: Vec<Extent>,
    /// The same for the transaction that a commit writes now.
    pub(super) committing: Vec<Extent>,
    /// Data extents of this transaction that no file uses any more.
    pub(super) dropped: Vec<Extent>,
    /// Changes that the free-space tree does not have yet. Only a commit has some.
    pub(super) changes: Vec<SpaceChange>,
    /// Extents that are free after the requests of the present phase.
    fresh: Vec<Extent>,
    /// Extents that are free after the requests of the other phase.
    waiting: Vec<Extent>,
    phase: usize,
    /// The last group for data and for metadata.
    last: [usize; 2],
}

impl Space {
    pub(super) const fn new() -> Self {
        Self {
            groups: Vec::new(),
            metadata_free: 0,
            pinned: Vec::new(),
            committing: Vec::new(),
            dropped: Vec::new(),
            changes: Vec::new(),
            fresh: Vec::new(),
            waiting: Vec::new(),
            phase: 0,
            last: [0; 2],
        }
    }

    pub(super) fn group_index(&self, logical: u64) -> Result<usize> {
        self.groups
            .partition_point(|group| group.logical <= logical)
            .checked_sub(1)
            .filter(|&index| logical < self.groups[index].end())
            .ok_or(BtrfsError::LogicalAddressUnmapped { logical })
    }

    /// Makes an extent free for the next allocation.
    pub(super) fn give(&mut self, logical: u64, length: u64) {
        self.set(Extent { logical, length }, true);
    }

    /// Takes an extent from the free space.
    pub(super) fn take(&mut self, logical: u64, length: u64) {
        self.set(Extent { logical, length }, false);
    }

    fn set(&mut self, extent: Extent, free: bool) {
        let Ok(index) = self.group_index(extent.logical) else {
            return;
        };
        let group = &mut self.groups[index];
        let change = |value: &mut u64| {
            *value = if free {
                *value + extent.length
            } else {
                value.saturating_sub(extent.length)
            };
        };
        change(&mut group.free);
        if group.flags & content::METADATA != 0 {
            change(&mut self.metadata_free);
        }
        let (first, count) = group.bits_of(extent);
        // A group without a map reads the trees later, and they have the change.
        if let Some(map) = &mut group.map {
            if free {
                map.set(first, count);
            } else {
                map.clear(first, count);
            }
        }
    }

    /// Calls `visit` with the extents that are not in the trees but not free either.
    pub(super) fn visit_held(&self, visit: &mut dyn FnMut(Extent)) {
        for list in [
            &self.pinned,
            &self.committing,
            &self.dropped,
            &self.fresh,
            &self.waiting,
        ] {
            list.iter().copied().for_each(&mut *visit);
        }
    }

    /// The free bytes of the groups for tree blocks.
    pub(super) const fn metadata_free(&self) -> u64 {
        self.metadata_free
    }

    /// The free bytes of the groups for the chunk tree.
    pub(super) fn system_free(&self) -> u64 {
        let groups = self.groups.iter();
        let groups = groups.filter(|group| group.flags & content::SYSTEM != 0);
        groups.map(|group| group.free).sum()
    }

    /// Adds the last group. The list has the space for it.
    pub(super) fn push(&mut self, group: Group) {
        if group.flags & content::METADATA != 0 {
            self.metadata_free += group.free;
        }
        self.groups.push(group);
    }

    pub(super) fn pop(&mut self) {
        if let Some(group) = self.groups.pop()
            && group.flags & content::METADATA != 0
        {
            self.metadata_free -= group.free.min(self.metadata_free);
        }
    }

    fn set_map(&mut self, index: usize, map: FreeMap) {
        let group = &mut self.groups[index];
        let old = group.free;
        group.set_map(map);
        if group.flags & content::METADATA != 0 {
            self.metadata_free = self.metadata_free.saturating_sub(old) + group.free;
        }
    }

    /// Whether extents become free later.
    pub(super) fn has_held(&self) -> bool {
        let mut found = false;
        self.visit_held(&mut |_| found = true);
        found
    }

    /// Lets the extents wait for the requests that use them now.
    fn release_later(&mut self, mut extents: Vec<Extent>) {
        if self.fresh.is_empty() {
            self.fresh = extents;
        } else if self.fresh.try_reserve(extents.len()).is_ok() {
            self.fresh.append(&mut extents);
        }
        // Without memory, the space stays in use until the next open.
    }

    /// Frees the extents of a complete commit.
    pub(super) fn end_commit(&mut self, users: &Users) {
        let extents = core::mem::take(&mut self.committing);
        self.release_later(extents);
        self.release(users);
    }

    /// Frees the data extents that an operation took out of a file.
    pub(super) fn end_change(&mut self, users: &Users) {
        if !self.dropped.is_empty() {
            let extents = core::mem::take(&mut self.dropped);
            self.release_later(extents);
        }
        self.release(users);
    }

    /// Whether a group has space for data.
    pub(super) fn has_free_data(&self) -> bool {
        self.groups
            .iter()
            .any(|group| group.flags & content::DATA != 0 && group.free > 0)
    }

    /// Frees the extents that no request uses any more.
    pub(super) fn release(&mut self, users: &Users) {
        for _ in 0..2 {
            if self.fresh.is_empty() && self.waiting.is_empty() {
                return;
            }
            self.next_phase(users);
        }
    }

    /// Begins another phase if the requests of the last one are done. Returns the number
    /// of the phase before the present one.
    pub(super) fn next_phase(&mut self, users: &Users) -> usize {
        if users.is_idle(1 - self.phase) {
            let free = core::mem::take(&mut self.waiting);
            for extent in &free {
                self.give(extent.logical, extent.length);
            }
            self.waiting = core::mem::take(&mut self.fresh);
            self.phase = 1 - self.phase;
            users.present.store(self.phase, Ordering::Release);
        }
        1 - self.phase
    }
}

impl Change<'_> {
    /// Takes at most `wanted` bytes from the groups for `kind`, in one piece. Only
    /// data can be shorter.
    #[inline(never)]
    pub(super) fn allocate(
        &mut self,
        kind: u64,
        wanted: u64,
        align: u64,
        goal: Option<u64>,
    ) -> Result<Extent> {
        let is_data = kind & content::DATA != 0;
        let count = self.state.space.groups.len();
        let first = goal
            .and_then(|goal| self.state.space.group_index(goal).ok())
            .unwrap_or(self.state.space.last[usize::from(is_data)]);
        let mut best: Option<Extent> = None;
        for turn in 0..count {
            let index = (first + turn) % count;
            let group = &self.state.space.groups[index];
            let smallest = if is_data { align } else { wanted };
            if group.flags & kind == 0 || group.free < smallest {
                continue;
            }
            if group.map.is_none() {
                // `Metadata::change` reads the map, and starts the operation again.
                self.state.missing = Some(Missing::Group(index));
                return Err(BtrfsError::DiskFull);
            }
            let found = self.state.space.groups[index].find(wanted, align, goal);
            let Some(found) = found.filter(|found| is_data || found.length == wanted) else {
                continue;
            };
            if best.is_none_or(|best| found.length > best.length) {
                best = Some(found);
            }
            if found.length == wanted || goal.is_some() && turn == 0 {
                break;
            }
        }
        let found = best.ok_or(BtrfsError::DiskFull)?;
        self.note(Undo::Taken {
            logical: found.logical,
            length: found.length,
        })?;
        let space = &mut self.state.space;
        space.take(found.logical, found.length);
        let index = space.group_index(found.logical)?;
        space.last[usize::from(is_data)] = index;
        let group = &mut space.groups[index];
        let (bit, bits) = group.bits_of(found);
        group.cursor = bit + bits;
        Ok(found)
    }

    /// Makes space free that the last commit does not use and that no request reads.
    pub(super) fn give(&mut self, extent: Extent) -> Result<()> {
        let Extent { logical, length } = extent;
        self.note(Undo::Given { logical, length })?;
        self.state.space.give(logical, length);
        Ok(())
    }

    /// Notes that the space of an extent becomes free after the commit.
    pub(super) fn pin(&mut self, extent: Extent) -> Result<()> {
        Ok(try_push(&mut self.state.space.pinned, extent)?)
    }
}

impl Metadata {
    /// Reads the map of a group.
    #[inline(never)]
    pub(super) fn load_group(&mut self, io: &dyn Blocks, index: usize) -> Result<()> {
        let group = &self.space.groups[index];
        let mut map = FreeMap::new(group.bits()?)?;
        self.view(io).read_free_space(group, &mut map)?;
        io.visit_chunks(&mut |chunk| {
            if chunk.logical == group.logical {
                visit_reserved(chunk, &mut |extent| {
                    let (first, count) = group.bits_of(extent);
                    map.clear(first, count);
                });
            }
        });
        self.space.visit_held(&mut |extent| {
            if let Some(extent) = group.part_of(extent) {
                let (first, count) = group.bits_of(extent);
                map.clear(first, count);
            }
        });
        self.space.set_map(index, map);
        Ok(())
    }
}

impl View<'_> {
    /// Returns the space for data, as files can use it.
    pub(super) fn space(self) -> BtrfsSpace {
        let (mut total, mut free, mut copies) = (0, 0, 1);
        for group in &self.state.space.groups {
            if group.flags & content::DATA != 0 {
                total += group.length;
                free += group.free;
            }
        }
        let mut in_chunks: u64 = 0;
        self.io.visit_chunks(&mut |chunk| {
            if chunk.flags & content::DATA != 0 {
                copies = chunk.copies() as u64;
            }
            in_chunks = in_chunks.saturating_add(chunk.length * chunk.copies() as u64);
        });
        let mut devices: u64 = 0;
        let mut index = 0;
        while let Some(device) = self.state.superblock.device(index) {
            devices = devices.saturating_add(device.total_bytes.get());
            index += 1;
        }
        let rest = devices.saturating_sub(in_chunks) / copies;
        BtrfsSpace {
            total: total + rest,
            free: free + rest,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use fsmnt_testkit::{Random, checked_locks};
    use spin::Mutex;

    use super::*;

    #[test]
    fn a_search_finds_the_runs_of_the_model() {
        let mut random = Random::new(5);
        let bits = 1000;
        let mut map = FreeMap::new(bits).expect("memory");
        let mut model = vec![false; bits];
        for _ in 0..3000 {
            let first = random.below(bits);
            let count = random.below((bits - first).min(90) + 1);
            let free = random.below(2) == 0;
            if free {
                map.set(first, count);
            } else {
                map.clear(first, count);
            }
            model[first..first + count].fill(free);
            assert_eq!(map.count(), model.iter().filter(|free| **free).count());

            let (align, shift) = ([1, 4, 16][random.below(3)], random.below(16));
            let shift = shift % align;
            let wanted = align * (1 + random.below(3));
            let (start, length) = map.find(first, bits, wanted, (align, shift));
            let run = |start: usize| model[start..].iter().take_while(|free| **free).count();
            let expected = (first..bits)
                .filter(|start| (start + shift).is_multiple_of(align))
                .find(|&start| run(start) >= wanted);
            match expected {
                Some(expected) => assert_eq!((start, length), (expected, wanted)),
                None => assert!(length < wanted && run(start) >= length),
            }
        }
    }

    #[test]
    fn a_dropped_extent_waits_for_the_requests_that_came_before() {
        let extent = Extent {
            logical: 0,
            length: 4096,
        };
        let users = Users::new(checked_locks()).expect("locks");
        let space = Mutex::new(Space::new());
        let enter = || users.begin().enter(&space.lock()).expect("the phase");
        let (begun, start) = channel();
        let (done, end) = channel::<()>();
        let second = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                let _user = enter();
                begun.send(()).expect("the other thread waits");
                // The other end goes away.
                let _ = end.into_iter().next();
            });
            start.recv().expect("the first request");
            space.lock().dropped.push(extent);
            space.lock().end_change(&users);
            // This one cannot find the extent any more.
            let second = enter();
            space.lock().release(&users);
            assert!(space.lock().has_held());
            drop(done);
            first.join().expect("the first request");
            second
        });
        space.lock().release(&users);
        assert!(!space.lock().has_held());
        drop(second);
    }
}
