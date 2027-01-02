//! The changes of references that the extent tree does not have yet.
//!
//! A change of a tree copies its blocks, and each copy changes references in the
//! extent tree. That tree copies its own blocks for it. To end this, a change only
//! notes the references here. The commit brings them to the extent tree, and
//! repeats that for the references that this changes.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use super::state::{Change, Undo};
use super::table::Table;
use crate::{BtrfsError, Result};

/// The end of a list.
const NONE: u32 = u32::MAX;

/// Who uses an extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum User {
    /// A block of a tree.
    Tree { root: u64 },
    /// A tree block that several trees share points to this block.
    SharedTree { parent: u64 },
    /// A file. `offset` is the place of the start of the extent in the file.
    Data { root: u64, inode: u64, offset: u64 },
    /// A leaf that several trees share points to this data. So it has no owner.
    SharedData { parent: u64 },
}

/// An extent, and what it has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Target {
    pub(super) logical: u64,
    pub(super) length: u64,
    /// The level of a tree block, or `None` for data.
    pub(super) level: Option<u8>,
}

/// The changes of one extent.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a fact about the extent, and all combinations occur"
)]
#[derive(Clone, Copy, Debug)]
pub(super) struct Head {
    pub(super) target: Target,
    /// The first change in the list.
    first: u32,
    /// The sum of the changes.
    pub(super) delta: i64,
    /// Whether the extent tree has no item for it yet.
    pub(super) is_new: bool,
    /// Whether the running transaction allocated it.
    pub(super) is_born: bool,
    /// Whether the references of the block itself must name the block and not its
    /// tree.
    pub(super) uses_full_references: bool,
    /// Whether the extent tree has to change.
    pub(super) is_pending: bool,
}

#[derive(Clone, Copy, Debug)]
struct Counted {
    user: User,
    count: i64,
    next: u32,
}

pub(super) struct References {
    pub(super) heads: Vec<Head>,
    counts: Vec<Counted>,
    /// The index of the head of each extent.
    index: Table<u32>,
    /// The number of pending heads, or more.
    pub(super) pending: usize,
}

impl References {
    pub(super) const fn new() -> Self {
        Self {
            heads: Vec::new(),
            counts: Vec::new(),
            index: Table::new(),
            pending: 0,
        }
    }

    pub(super) fn clear(&mut self) {
        self.heads.clear();
        self.counts.clear();
        self.index.clear();
        self.pending = 0;
    }

    pub(super) fn find(&self, logical: u64) -> Option<&Head> {
        let index = *self.index.get(logical)?;
        self.heads.get(index as usize)
    }

    pub(super) fn restore_head(&mut self, index: usize, old: Head) {
        self.heads[index] = old;
    }

    pub(super) fn restore_count(&mut self, index: usize, old: i64) {
        self.counts[index].count = old;
    }

    /// Returns a changed user of an extent, the change, and the place of the next one.
    pub(super) fn user_at(&self, place: u32) -> Option<(User, i64, u32)> {
        let counted = self.counts.get(place as usize)?;
        Some((counted.user, counted.count, counted.next))
    }
}

impl Head {
    /// The place of the first changed user.
    pub(super) const fn first_user(&self) -> u32 {
        self.first
    }
}

fn short_index(length: usize) -> Result<u32> {
    u32::try_from(length)
        .ok()
        .filter(|index| *index != NONE)
        .ok_or(BtrfsError::OutOfMemory)
}

impl Change<'_> {
    /// Returns the index of the head of an extent, and makes one if there is none.
    fn head(&mut self, target: Target) -> Result<usize> {
        let references = &mut self.state.references;
        if let Some(&index) = references.index.get(target.logical) {
            return Ok(index as usize);
        }
        let index = short_index(references.heads.len())?;
        references.index.reserve()?;
        try_push(
            &mut references.heads,
            Head {
                target,
                first: NONE,
                delta: 0,
                is_new: false,
                is_born: false,
                uses_full_references: false,
                is_pending: false,
            },
        )?;
        references.index.put(target.logical, index);
        Ok(index as usize)
    }

    pub(super) fn change_head(&mut self, index: usize, edit: impl FnOnce(&mut Head)) -> Result<()> {
        let old = self.state.references.heads[index];
        self.note(Undo::Head { index, old })?;
        edit(&mut self.state.references.heads[index]);
        Ok(())
    }

    /// Notes that an extent is new. Its first user comes with
    /// [`add_user`](Self::add_user).
    pub(super) fn add_extent(&mut self, target: Target) -> Result<()> {
        let index = self.head(target)?;
        self.change_head(index, |head| {
            head.target = target;
            head.is_new = true;
            head.is_born = true;
            head.uses_full_references = false;
        })
    }

    /// Notes that the children of a tree block name the block as their user.
    pub(super) fn set_full_references(&mut self, target: Target) -> Result<()> {
        let index = self.head(target)?;
        self.change_head(index, |head| {
            head.uses_full_references = true;
            head.is_pending = true;
        })
    }

    /// Changes the length of an extent that the extent tree does not have yet and that
    /// has one user. Returns whether it is such an extent.
    pub(super) fn extend_new_extent(&mut self, logical: u64, length: u64) -> Result<bool> {
        let Some(&index) = self.state.references.index.get(logical) else {
            return Ok(false);
        };
        let head = self.state.references.heads[index as usize];
        if !head.is_new || head.delta != 1 {
            return Ok(false);
        }
        self.change_head(index as usize, |head| head.target.length = length)?;
        Ok(true)
    }

    /// Forgets a new extent that nobody uses.
    pub(super) fn forget_extent(&mut self, logical: u64) -> Result<()> {
        let Some(&index) = self.state.references.index.get(logical) else {
            return Ok(());
        };
        self.change_head(index as usize, |head| {
            head.is_new = false;
            head.is_born = false;
            head.is_pending = false;
        })
    }

    pub(super) fn add_user(&mut self, target: Target, user: User) -> Result<()> {
        self.count_user(target, user, 1).map(drop)
    }

    /// Removes a user. Returns whether nobody uses a new extent any more.
    pub(super) fn drop_user(&mut self, target: Target, user: User) -> Result<bool> {
        let index = self.count_user(target, user, -1)?;
        let head = &self.state.references.heads[index];
        Ok(head.is_new && head.delta == 0)
    }

    fn count_user(&mut self, target: Target, user: User, change: i64) -> Result<usize> {
        let index = self.head(target)?;
        let old = self.state.references.heads[index];
        let counts = &mut self.state.references.counts;
        let mut place = old.first;
        while let Some(counted) = counts.get(place as usize) {
            if counted.user == user {
                break;
            }
            place = counted.next;
        }
        let mut first = old.first;
        if place == NONE {
            place = short_index(counts.len())?;
            let (count, next) = (0, old.first);
            try_push(counts, Counted { user, count, next })?;
            first = place;
        }
        let place = place as usize;
        let count = counts[place].count;
        self.note(Undo::Count {
            index: place,
            old: count,
        })?;
        self.state.references.counts[place].count = count + change;
        self.change_head(index, |head| {
            head.first = first;
            head.delta += change;
            head.is_pending = true;
        })?;
        if !old.is_pending {
            self.state.references.pending += 1;
        }
        Ok(index)
    }

    /// Forgets the changes of an extent that the extent tree has now.
    pub(super) fn settle_head(&mut self, index: usize) -> Result<()> {
        let mut next = self.state.references.heads[index].first;
        while let Some(counted) = self.state.references.counts.get(next as usize).copied() {
            if counted.count != 0 {
                self.note(Undo::Count {
                    index: next as usize,
                    old: counted.count,
                })?;
                self.state.references.counts[next as usize].count = 0;
            }
            next = counted.next;
        }
        self.change_head(index, |head| {
            head.delta = 0;
            head.is_new = false;
            head.uses_full_references = false;
            head.is_pending = false;
        })
    }
}
