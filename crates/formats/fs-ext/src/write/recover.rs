//! Brings a volume that was not closed to a clean state.

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_collect, try_zeroed};
use fsmnt_parser_core::sync::Locks;

use super::change::Change;
use super::metadata::View;
use super::{
    ExtWriter, check_features, check_state, journal, open_layout, read_at, seal_superblock,
    superblock, write_at,
};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::feature_flags::{IncompatFeatures, RoCompatFeatures};
use crate::io::{Read, Seek, Write};
use crate::journal::{FastCommitStopReason, JournalReplay, OverlaySource, StopReason};
use crate::orphan::parse::{scan_orphan_file, walk_legacy_chain};
use crate::orphan::plan::{OrphanDisposition, OrphanPlan};
use crate::time::ExtTimestamp;

/// What a recovery changed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtRecovery {
    /// The transactions of the journal.
    pub transactions: u32,
    /// The fast commits after them.
    pub fast_commits: u32,
    /// The removed files that were still open.
    pub removed_files: u32,
    /// The files that were not cut completely.
    pub cut_files: u32,
}

impl ExtWriter {
    /// Opens a volume that was not closed, for changes.
    ///
    /// It writes the blocks of the journal to their places. Then it frees the
    /// files that were removed while they were open, and ends the truncations
    /// that did not end. A crash in the middle of it does no damage: the next
    /// recovery starts again. `time` becomes the time of the deletions.
    ///
    /// A clean volume has no such work, and opens as with [`new`](Self::new).
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::NotWritable`] if the journal is damaged, and else the
    /// errors of [`new`](Self::new).
    pub fn recover<T: Read + Write + Seek>(
        fs: &mut T,
        locks: Locks,
        time: ExtTimestamp,
    ) -> Result<Self> {
        let ext = open_layout(fs, Ext::open_lenient)?;
        check_features(&ext)?;
        let (host, offset) = ext.superblock_host();
        let mut block = try_zeroed(ext.block_size() as usize)?;
        read_at(fs, host * u64::from(ext.block_size()), &mut block)?;
        check_state(&ext, &block[offset..offset + superblock::SIZE])?;
        let mut recovery = None;
        let ext = if ext.needs_journal_recovery() {
            recovery = Some(replay_journal(&ext, fs)?);
            open_layout(fs, Ext::open_lenient)?
        } else {
            ext
        };
        let mut writer = Self::open_recovered(ext, fs, locks)?;
        writer.recovery = recovery;
        writer.release_orphans(fs, time)?;
        Ok(writer)
    }

    fn release_orphans<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        time: ExtTimestamp,
    ) -> Result<()> {
        let head = self
            .metadata
            .get_mut()
            .superblock_u32(superblock::LAST_ORPHAN);
        if head == 0 && !self.ext.has_orphan_present() {
            return Ok(());
        }
        if self.log.is_none() {
            // Linux does not use the lists without a journal.
            return Err(ExtError::OrphanRecoveryRequired);
        }
        let mut plan = OrphanPlan::default();
        walk_legacy_chain(&self.ext, fs, head, &mut plan)?;
        if plan.stop.is_none() {
            scan_orphan_file(&self.ext, fs, &mut plan)?;
        }
        let first = self.ext.first_inode();
        let is_system = plan
            .legacy
            .iter()
            .map(|entry| entry.inode)
            .chain(plan.orphan_file.iter().map(|entry| entry.inode))
            .any(|inode| inode < first);
        if plan.stop.is_some() || is_system {
            return Err(ExtError::NotWritable {
                reason: "its list of removed files is damaged",
            });
        }
        let is_removed =
            |disposition: &OrphanDisposition| matches!(disposition, OrphanDisposition::Unlinked);
        let dispositions = || {
            let listed = plan.legacy.iter().map(|entry| &entry.disposition);
            listed.chain(plan.orphan_file.iter().map(|entry| &entry.disposition))
        };
        let all = u32::try_from(dispositions().count()).unwrap_or(u32::MAX);
        let removed = dispositions().filter(|&disposition| is_removed(disposition));
        let removed = u32::try_from(removed.count()).unwrap_or(u32::MAX);
        let recovery = self.recovery.get_or_insert_default();
        recovery.removed_files = removed;
        recovery.cut_files = all - removed;
        self.metadata.get_mut().orphans = try_collect(plan.legacy.iter().map(|entry| entry.inode))?;
        for entry in &plan.legacy {
            self.release_orphan(fs, entry.inode, entry.disposition, time, None)?;
        }
        let file = self.ext.orphan_file_inum();
        for entry in &plan.orphan_file {
            let file = self.ext.inode(fs, file)?.open_file()?;
            let block = file.logical_to_physical_block(fs, entry.file_block_index)?;
            let slot = Some((block, entry.slot_index));
            self.release_orphan(fs, entry.inode, entry.disposition, time, slot)?;
        }
        if self.ext.has_orphan_present() {
            let clear = |change: &mut Change<'_>, _: &mut View<'_, '_, T>| {
                let none = RoCompatFeatures::empty();
                change.set_ro_compat(none, RoCompatFeatures::ORPHAN_PRESENT)
            };
            self.run(fs, time, clear, |(), _| {})?;
        }
        self.sync(fs)
    }

    fn release_orphan<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        number: u32,
        disposition: OrphanDisposition,
        time: ExtTimestamp,
        slot: Option<(u64, u32)>,
    ) -> Result<()> {
        if matches!(disposition, OrphanDisposition::Unlinked) {
            return self.free_inode(fs, number, time, slot);
        }
        let cut = |change: &mut Change<'_>, fs: &mut View<'_, '_, T>, limit| {
            let inode = change.inode(fs, number)?;
            let keep = inode.size().div_ceil(change.ext.block_size().into());
            if inode.maps_blocks() && change.cut(fs, number, keep, limit)? {
                return Ok(true);
            }
            change.remove_orphan(fs, number)?;
            if let Some(slot) = slot {
                change.clear_orphan_slot(fs, slot)?;
            }
            Ok(false)
        };
        while self.run_with_limit(fs, time, cut, |_, _| {})? {}
        Ok(())
    }
}

impl Change<'_> {
    /// Clears a place in the orphan file.
    pub(super) fn clear_orphan_slot<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        (block, index): (u64, u32),
    ) -> Result<()> {
        let file = self.ext.orphan_file_inum();
        let generation = self.inode(fs, file)?.generation();
        let offset = index as usize * 4;
        Ok(self
            .mutator
            .patch_orphan_file_block(fs, block, file, generation, |bytes| {
                bytes[offset..offset + 4].fill(0);
                Ok(())
            })?)
    }
}

/// Writes the blocks of the journal to their places, and makes it empty.
fn replay_journal<T: Read + Write + Seek>(ext: &Ext, fs: &mut T) -> Result<ExtRecovery> {
    let replay = JournalReplay::build(ext, fs)?;
    let plan = replay.plan();
    let fast = replay.fast_commit_plan();
    // A commit that did not end leaves such blocks after the last good one.
    let damaged = plan.stop.as_ref().is_some_and(|stop| {
        matches!(
            stop.reason,
            StopReason::DataBlockChecksumInvalid { .. } | StopReason::DescriptorBodyInvalid
        )
    }) || fast
        .and_then(|plan| plan.stop.as_ref())
        .is_some_and(|stop| {
            !matches!(
                stop.reason,
                FastCommitStopReason::HeadTidMismatch { .. }
                    | FastCommitStopReason::TailChecksumInvalid { .. }
                    | FastCommitStopReason::RegionExhaustedMidTransaction
            )
        });
    if damaged {
        return Err(ExtError::NotWritable {
            reason: "its journal is damaged",
        });
    }
    let recovery = ExtRecovery {
        transactions: u32::try_from(plan.committed.len()).unwrap_or(u32::MAX),
        fast_commits: fast.map_or(0, |plan| plan.transactions_replayed),
        ..ExtRecovery::default()
    };
    let last = plan
        .committed
        .last()
        .map(|transaction| transaction.sequence);
    let last = last.max(fast.and_then(|plan| plan.last_committed_tid));
    let block_size = u64::from(ext.block_size());
    for (block, content) in replay.blocks() {
        write_at(fs, block * block_size, content)?;
    }
    fs.flush()?;
    // The replay gives the same result again until the journal is empty, and the
    // superblock states until then that it is necessary.
    let (host, offset) = ext.superblock_host();
    let place = host * block_size + offset as u64;
    let clean = &replay.sb_host_block_content()[offset..offset + superblock::SIZE];
    let mut dirty = try_zeroed(superblock::SIZE)?;
    dirty.copy_from_slice(clean);
    let features = le_u32(&dirty, superblock::INCOMPAT) | IncompatFeatures::RECOVER.bits();
    dirty[superblock::INCOMPAT..][..4].copy_from_slice(&features.to_le_bytes());
    seal_superblock(ext, &mut dirty);
    write_at(fs, place, &dirty)?;
    journal::clear(ext, fs, last)?;
    write_at(fs, place, clean)?;
    fs.flush()?;
    Ok(recovery)
}
