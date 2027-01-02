//! The clusters of a stream, as a list of data runs.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};

use super::bytes::{append, fill_at, narrow, read_at, wide, write_at};
#[cfg(feature = "compression")]
use crate::data_run_map::DataRunMap;
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};

/// Clusters that are contiguous in the stream and in the volume. `None` is a
/// hole.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Run {
    pub(super) lcn: Option<u64>,
    pub(super) length: u64,
}

impl Run {
    pub(super) const fn hole(length: u64) -> Self {
        Self { lcn: None, length }
    }

    /// The part of the run after its first `count` clusters.
    fn skip(self, count: u64) -> Self {
        Self {
            lcn: self.lcn.map(|lcn| lcn + count),
            length: self.length - count,
        }
    }

    fn take(self, count: u64) -> Self {
        Self {
            length: self.length.min(count),
            ..self
        }
    }
}

/// All runs of a stream. Two runs that one run can describe are never
/// neighbors.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct Runs {
    list: Vec<Run>,
    /// The first cluster of each run in the stream.
    starts: Vec<u64>,
    length: u64,
}

const ZEROS: &[u8] = &[0; 4096];

impl Runs {
    pub(super) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            list: try_to_vec(&self.list)?,
            starts: try_to_vec(&self.starts)?,
            length: self.length,
        })
    }

    pub(super) fn list(&self) -> &[Run] {
        &self.list
    }

    /// The number of clusters, with the holes.
    pub(super) const fn length(&self) -> u64 {
        self.length
    }

    /// The number of clusters without the holes.
    pub(super) fn allocated(&self) -> u64 {
        let stored = self.list.iter().filter(|run| run.lcn.is_some());
        stored.map(|run| run.length).sum()
    }

    pub(super) fn has_hole(&self) -> bool {
        self.list.iter().any(|run| run.lcn.is_none())
    }

    /// The cluster after the last one of the stream.
    pub(super) fn next_lcn(&self) -> Option<u64> {
        self.list.iter().rev().find_map(|run| {
            let lcn = run.lcn?;
            Some(lcn + run.length)
        })
    }

    pub(super) fn push(&mut self, run: Run) -> Result<()> {
        if run.length == 0 {
            return Ok(());
        }
        let length = self
            .length
            .checked_add(run.length)
            .ok_or(NtfsError::FileTooLarge)?;
        match self.list.last_mut() {
            Some(last) if last.lcn.map(|lcn| lcn + last.length) == run.lcn => {
                last.length += run.length;
            }
            _ => {
                try_push(&mut self.starts, self.length)?;
                try_push(&mut self.list, run)?;
            }
        }
        self.length = length;
        Ok(())
    }

    /// Returns the clusters from `vcn` to the end of their run.
    pub(super) fn at(&self, vcn: u64) -> Option<Run> {
        if vcn >= self.length {
            return None;
        }
        let index = self.index_of(vcn);
        Some(self.list.get(index)?.skip(vcn - self.starts[index]))
    }

    fn index_of(&self, vcn: u64) -> usize {
        let after = self.starts.partition_point(|start| *start <= vcn);
        after.saturating_sub(1)
    }

    /// Calls `visit` with each run of `start..end`, and with its first cluster.
    pub(super) fn for_range(
        &self,
        start: u64,
        end: u64,
        mut visit: impl FnMut(u64, Run) -> Result<()>,
    ) -> Result<()> {
        let index = self.index_of(start);
        let runs = self.list.iter().zip(&self.starts).skip(index);
        for (run, &first) in runs.take_while(|(_, first)| **first < end) {
            if first + run.length > start {
                let from = first.max(start);
                visit(from, run.skip(from - first).take(end - from))?;
            }
        }
        Ok(())
    }

    /// Whether a cluster of `start..end` is a hole.
    pub(super) fn has_hole_in(&self, start: u64, end: u64) -> bool {
        let mut is_hole = false;
        // The visitor does not fail.
        let _ = self.for_range(start, end, |_, run| {
            is_hole |= run.lcn.is_none();
            Ok(())
        });
        is_hole
    }

    /// Returns the runs with `place` in the place of the clusters from `vcn`.
    pub(super) fn with(&self, vcn: u64, place: &Self) -> Result<Self> {
        let mut result = Self::default();
        self.for_range(0, vcn, |_, run| result.push(run))?;
        for run in &place.list {
            result.push(*run)?;
        }
        self.for_range(vcn + place.length, self.length, |_, run| result.push(run))?;
        Ok(result)
    }

    /// Returns the first `length` clusters.
    pub(super) fn first(&self, length: u64) -> Result<Self> {
        let mut result = Self::default();
        self.for_range(0, length, |_, run| result.push(run))?;
        Ok(result)
    }

    /// Adds the runs of mapping pairs, which start after the runs of `self`.
    pub(super) fn decode(&mut self, mut pairs: &[u8], clusters: u64) -> Option<Result<()>> {
        let mut lcn = 0_i64;
        loop {
            let (&header, rest) = pairs.split_first()?;
            if header == 0 {
                return Some(Ok(()));
            }
            let (length_size, lcn_size) = (usize::from(header & 15), usize::from(header >> 4));
            let length = u64::try_from(signed(rest.get(..length_size)?)?).ok()?;
            let distance = rest.get(length_size..length_size + lcn_size)?;
            let mut run = Run::hole(length);
            if lcn_size > 0 {
                lcn = lcn.checked_add(signed(distance)?)?;
                let start = u64::try_from(lcn).ok()?;
                if start.checked_add(length)? > clusters {
                    return None;
                }
                run.lcn = Some(start);
            }
            if length == 0 {
                return None;
            }
            if let Err(error) = self.push(run) {
                return Some(Err(error));
            }
            pairs = &rest[length_size + lcn_size..];
        }
    }

    /// Checks `length` bytes from `offset`, and calls `visit` with the place of
    /// each part in the volume and with the number of its bytes.
    pub(super) fn for_bytes(
        &self,
        cluster_size: u64,
        offset: u64,
        length: u64,
        mut visit: impl FnMut(Option<u64>, u64) -> Result<()>,
    ) -> Result<()> {
        let end = offset.checked_add(length).ok_or(NtfsError::FileTooLarge)?;
        if length == 0 {
            return Ok(());
        }
        if end.div_ceil(cluster_size) > self.length {
            return Err(crate::io::ErrorKind::UnexpectedEof.into());
        }
        self.for_range(
            offset / cluster_size,
            end.div_ceil(cluster_size),
            |vcn, run| {
                let start = vcn * cluster_size;
                let from = offset.max(start);
                let to = end.min(start + run.length * cluster_size);
                visit(
                    run.lcn.map(|lcn| lcn * cluster_size + (from - start)),
                    to - from,
                )
            },
        )
    }

    /// Reads from the clusters. A hole gives zeros.
    pub(super) fn read<T: Read + Seek>(
        &self,
        fs: &mut T,
        cluster_size: u64,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        let mut done = 0;
        self.for_bytes(cluster_size, offset, wide(data.len()), |place, length| {
            let part = &mut data[done..done + narrow(length)?];
            done += part.len();
            if let Some(place) = place {
                read_at(fs, place, part)?;
            } else {
                part.fill(0);
            }
            Ok(())
        })
    }

    /// Writes to the clusters, which must not have a hole in this part.
    pub(super) fn write<T: Write + Seek>(
        &self,
        fs: &mut T,
        cluster_size: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let mut done = 0;
        self.for_bytes(cluster_size, offset, wide(data.len()), |place, length| {
            let part = &data[done..done + narrow(length)?];
            done += part.len();
            let place = place.ok_or(NtfsError::NotWritable {
                reason: "a structure of it has a hole",
            })?;
            write_at(fs, place, part)
        })
    }

    /// Writes zeros to the clusters, and leaves the holes.
    pub(super) fn clear<T: Write + Seek>(
        &self,
        fs: &mut T,
        cluster_size: u64,
        offset: u64,
        length: u64,
    ) -> Result<()> {
        self.for_bytes(cluster_size, offset, length, |place, length| {
            if let Some(place) = place {
                fill_at(fs, place, length, ZEROS)?;
            }
            Ok(())
        })
    }

    /// The same runs for a reader.
    #[cfg(feature = "compression")]
    pub(super) fn to_map(&self, cluster_size: u64) -> Result<DataRunMap> {
        let runs = self.list.iter().map(|run| {
            (
                run.lcn.map(|lcn| lcn * cluster_size),
                run.length * cluster_size,
            )
        });
        DataRunMap::from_segments(runs)
    }
}

/// A signed number of at most eight bytes.
fn signed(bytes: &[u8]) -> Option<i64> {
    let last = *bytes.last()?;
    let mut value = [if last & 0x80 == 0 { 0 } else { 0xFF }; 8];
    value.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(i64::from_le_bytes(value))
}

/// The shortest form of a signed number.
fn signed_length(value: i64) -> usize {
    let bytes = value.to_le_bytes();
    let fits = |length: &usize| signed(&bytes[..*length]) == Some(value);
    (1..8).find(fits).unwrap_or(8)
}

/// Writes mapping pairs, which store each run relative to the one before.
#[derive(Debug, Default)]
pub(super) struct PairEncoder {
    lcn: i64,
}

impl PairEncoder {
    /// The header of a run, then its length and its distance.
    fn parts(&self, run: Run) -> (i64, Option<i64>, usize, usize) {
        let length = run.length.cast_signed();
        let distance = run.lcn.map(|lcn| lcn.cast_signed() - self.lcn);
        let lcn_size = distance.map_or(0, signed_length);
        (length, distance, signed_length(length), lcn_size)
    }

    pub(super) fn size(&self, run: Run) -> usize {
        let (_, _, length_size, lcn_size) = self.parts(run);
        1 + length_size + lcn_size
    }

    /// Goes over a run that the caller only measures.
    pub(super) fn skip(&mut self, run: Run) {
        if let Some(lcn) = run.lcn {
            self.lcn = lcn.cast_signed();
        }
    }

    pub(super) fn push(&mut self, run: Run, pairs: &mut Vec<u8>) -> Result<()> {
        let (length, distance, length_size, lcn_size) = self.parts(run);
        let header = u8::try_from(lcn_size << 4 | length_size).expect("both sizes are at most 8");
        append(pairs, &[header])?;
        append(pairs, &length.to_le_bytes()[..length_size])?;
        if let Some(distance) = distance {
            append(pairs, &distance.to_le_bytes()[..lcn_size])?;
        }
        self.skip(run);
        Ok(())
    }
}
