//! The blocks of a file, and who uses a block.
//!
//! The catalog has an extent for each part of a stream, also for a hole. The tree of the
//! extents tells how many streams use a block. After a snapshot it starts empty, and the
//! blocks of the snapshot are not in it. An entry for such a block has the difference.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use fsmnt_parser_core::memory::try_push;

use super::bytes::{put, u32_at, u64_at};
use super::change::{Change, Nodes, Tree};
use super::record::{key, numbered_key};
use super::runs::Run;
use crate::catalog::{JKey, JObjType};
use crate::error::{ApfsError, Result};
use crate::extent::J_FILE_EXTENT_LEN_MASK;
use crate::io::ReadAt;

const KIND: u64 = 60;
const NEW: u64 = 1;
const UPDATE: u64 = 2;
/// An update has no owner.
const NO_OWNER: u64 = u64::MAX;
/// The size of a record in the tree of the extents.
const OWNER_RECORD: usize = 20;

/// Blocks of a stream in a row. All numbers count blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Extent {
    /// The place in the file.
    pub(super) index: u64,
    pub(super) length: u64,
    /// The place on the volume. Zero is a hole.
    pub(super) place: u64,
}

impl Extent {
    pub(super) const fn end(self) -> u64 {
        self.index + self.length
    }

    /// The part in `start..end`.
    pub(super) fn part(self, start: u64, end: u64) -> Option<Self> {
        let index = self.index.max(start);
        let end = self.end().min(end);
        (index < end).then(|| Self {
            index,
            length: end - index,
            place: if self.place == 0 {
                0
            } else {
                self.place + (index - self.index)
            },
        })
    }

    pub(super) fn run(self) -> Option<Run> {
        (self.place != 0).then_some(Run {
            start: self.place,
            length: self.length,
        })
    }
}

/// Returns the extents of a stream, and checks that they follow each other.
pub(super) fn extents_of(nodes: &impl Nodes, stream: u64) -> Result<Vec<Extent>> {
    let malformed = |reason| ApfsError::Malformed {
        structure: "j_file_extent_val_t",
        reason,
    };
    let block_size = u64::from(nodes.metadata().block_size);
    let mut extents: Vec<Extent> = Vec::new();
    let first = numbered_key(stream, JObjType::FileExtent, 0);
    nodes.scan(Tree::Catalog, &first, |key, value| {
        let header = JKey::parse(key)?;
        if header.obj_id != stream || header.kind != JObjType::FileExtent {
            return Ok(ControlFlow::Break(()));
        }
        let offset = u64_at(key, 8)?;
        let length = u64_at(value, 0)? & J_FILE_EXTENT_LEN_MASK;
        let end = extents.last().map_or(0, |extent| extent.end());
        if offset % block_size != 0
            || length == 0
            || !length.is_multiple_of(block_size)
            || offset / block_size < end
        {
            return Err(malformed("the extents of a file do not follow each other"));
        }
        let index = offset / block_size;
        if index > end {
            // A gap is a hole without a record.
            let hole = Extent {
                index: end,
                length: index - end,
                place: 0,
            };
            try_push(&mut extents, hole)?;
        }
        let place = u64_at(value, 8)?;
        let length = length / block_size;
        if place
            .checked_add(length)
            .is_none_or(|end| end > nodes.metadata().blocks)
        {
            return Err(malformed("an extent is outside of the container"));
        }
        try_push(
            &mut extents,
            Extent {
                index,
                length,
                place,
            },
        )?;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(extents)
}

/// The parts of `extents` outside of `start..end`, with `new` in between. The result has
/// no two extents that one can replace.
pub(super) fn replaced(
    extents: &[Extent],
    (start, end): (u64, u64),
    new: &[Extent],
) -> Result<Vec<Extent>> {
    let mut list: Vec<Extent> = Vec::new();
    list.try_reserve_exact(extents.len() + new.len() + 1)?;
    let head = extents.iter().filter_map(|extent| extent.part(0, start));
    let tail = extents
        .iter()
        .filter_map(|extent| extent.part(end, u64::MAX));
    for extent in head.chain(new.iter().copied()).chain(tail) {
        match list.last_mut() {
            Some(before)
                if before.end() == extent.index
                    && (before.place == 0 && extent.place == 0
                        || before.place != 0 && before.place + before.length == extent.place) =>
            {
                before.length += extent.length;
            }
            _ => list.push(extent),
        }
    }
    Ok(list)
}

/// Who uses some blocks.
#[derive(Clone, Copy, Debug)]
struct Owner {
    run: Run,
    kind: u64,
    object: u64,
    count: i32,
}

impl Owner {
    fn parse(key: &[u8], value: &[u8]) -> Result<Self> {
        let word = u64_at(value, 0)?;
        Ok(Self {
            run: Run {
                start: JKey::parse(key)?.obj_id,
                length: word & ((1 << KIND) - 1),
            },
            kind: word >> KIND,
            object: u64_at(value, 8)?,
            count: u32_at(value, 16)?.cast_signed(),
        })
    }
}

impl<S: ReadAt> Change<'_, S> {
    #[inline(never)]
    fn put_owner(&mut self, owner: Owner) -> Result<()> {
        let mut value = [0; OWNER_RECORD];
        put(
            &mut value,
            0,
            (owner.run.length | owner.kind << KIND).to_le_bytes(),
        );
        put(&mut value, 8, owner.object.to_le_bytes());
        put(&mut value, 16, owner.count.to_le_bytes());
        self.put(
            Tree::Extents,
            &key(owner.run.start, JObjType::Extent),
            &value,
        )
    }

    /// Notes that one stream uses new blocks.
    fn add_owner(&mut self, run: Run, object: u64) -> Result<()> {
        // The blocks before these can have the same owner.
        let before = key(run.start, JObjType::Extent);
        if let Some((key, value)) = self.floor(Tree::Extents, &before)? {
            let last = Owner::parse(&key, &value)?;
            if last.run.end() == run.start
                && (last.kind, last.object, last.count) == (NEW, object, 1)
            {
                let run = Run {
                    start: last.run.start,
                    length: last.run.length + run.length,
                };
                return self.put_owner(Owner { run, ..last });
            }
        }
        self.put_owner(Owner {
            run,
            kind: NEW,
            object,
            count: 1,
        })
    }

    /// Changes the number of streams that use `run` by `step`, which is 1 or -1. Blocks
    /// without a stream get free.
    fn count_owners(&mut self, run: Run, step: i32, is_held: bool) -> Result<()> {
        let mut start = run.start;
        while start < run.end() {
            let rest = Run {
                start,
                length: run.end() - start,
            };
            let found = self.floor(Tree::Extents, &key(start, JObjType::Extent))?;
            let owner = found
                .map(|(key, value)| Owner::parse(&key, &value))
                .transpose()?
                .and_then(|owner| Some((owner, owner.run.common(rest)?)));
            let Some((owner, part)) = owner else {
                let length = self.gap_after(rest)?;
                if self.metadata().snapshot == 0 {
                    return Err(ApfsError::Malformed {
                        structure: "j_phys_ext_val_t",
                        reason: "a block of a file has no owner",
                    });
                }
                self.put_owner(Owner {
                    run: Run { start, length },
                    kind: UPDATE,
                    object: NO_OWNER,
                    count: step,
                })?;
                start += length;
                continue;
            };
            self.delete(Tree::Extents, &key(owner.run.start, JObjType::Extent))?;
            let left = Run {
                start: owner.run.start,
                length: part.start - owner.run.start,
            };
            let right = Run {
                start: part.end(),
                length: owner.run.end() - part.end(),
            };
            for run in [left, right] {
                if run.length > 0 {
                    self.put_owner(Owner { run, ..owner })?;
                }
            }
            let count = owner.count.checked_add(step).ok_or(ApfsError::NoSpace)?;
            if count != 0 {
                self.put_owner(Owner {
                    run: part,
                    count,
                    ..owner
                })?;
            } else if owner.kind == NEW {
                self.free_data(part, is_held)?;
            }
            start = part.end();
        }
        Ok(())
    }

    /// The number of blocks from the start of `run` on that are not in the tree.
    #[inline(never)]
    fn gap_after(&self, run: Run) -> Result<u64> {
        let mut length = run.length;
        let first = key(run.start, JObjType::Extent);
        self.scan(Tree::Extents, &first, |key, _| {
            let next = JKey::parse(key)?.obj_id;
            length = length.min(next.saturating_sub(run.start));
            Ok(ControlFlow::Break(()))
        })?;
        Ok(length)
    }

    fn put_extent(&mut self, stream: u64, extent: Extent) -> Result<()> {
        let block_size = u64::from(self.metadata().block_size);
        let mut value = [0; 24];
        put(&mut value, 0, (extent.length * block_size).to_le_bytes());
        put(&mut value, 8, extent.place.to_le_bytes());
        let offset = extent.index * block_size;
        let key = numbered_key(stream, JObjType::FileExtent, offset);
        self.put(Tree::Catalog, &key, &value)
    }

    fn delete_extent(&mut self, stream: u64, extent: Extent) -> Result<()> {
        let offset = extent.index * u64::from(self.metadata().block_size);
        let key = numbered_key(stream, JObjType::FileExtent, offset);
        self.delete(Tree::Catalog, &key).map(drop)
    }

    /// Changes the extents of a stream from `old` to `new`. `blocks` are the new ones with
    /// data.
    pub(super) fn change_stream(
        &mut self,
        stream: u64,
        old: &[Extent],
        new: &[Extent],
        blocks: &[Run],
    ) -> Result<()> {
        for &extent in old.iter().filter(|extent| !new.contains(extent)) {
            self.delete_extent(stream, extent)?;
        }
        for &extent in new.iter().filter(|extent| !old.contains(extent)) {
            self.put_extent(stream, extent)?;
        }
        for &run in blocks {
            self.add_owner(run, stream)?;
        }
        Ok(())
    }

    /// Takes the blocks in `start..end` of a stream away from it.
    pub(super) fn leave_blocks(
        &mut self,
        extents: &[Extent],
        (start, end): (u64, u64),
        is_held: bool,
    ) -> Result<()> {
        for extent in extents {
            if let Some(run) = extent.part(start, end).and_then(Extent::run) {
                self.count_owners(run, -1, is_held)?;
            }
        }
        Ok(())
    }

    /// Notes one more stream for all blocks of `extents`.
    pub(super) fn share_blocks(&mut self, extents: &[Extent]) -> Result<()> {
        for run in extents.iter().filter_map(|extent| extent.run()) {
            self.count_owners(run, 1, false)?;
        }
        Ok(())
    }

    /// Returns how many files have a stream. A stream without a record has one.
    pub(super) fn stream_count(&self, stream: u64) -> Result<u32> {
        let value = self.get(Tree::Catalog, &key(stream, JObjType::DstreamId))?;
        value.map_or(Ok(1), |value| u32_at(&value, 0))
    }

    pub(super) fn set_stream_count(&mut self, stream: u64, count: u32) -> Result<()> {
        let key = key(stream, JObjType::DstreamId);
        if count == 0 {
            self.delete(Tree::Catalog, &key).map(drop)
        } else {
            self.put(Tree::Catalog, &key, &count.to_le_bytes())
        }
    }

    /// Removes one user of a stream, and the stream without a user.
    pub(super) fn leave_stream(&mut self, stream: u64, is_held: bool) -> Result<()> {
        let count = self.stream_count(stream)?;
        if count > 1 {
            return self.set_stream_count(stream, count - 1);
        }
        let extents = extents_of(self, stream)?;
        for &extent in &extents {
            self.delete_extent(stream, extent)?;
        }
        self.leave_blocks(&extents, (0, u64::MAX), is_held)?;
        self.set_stream_count(stream, 0)
    }
}
