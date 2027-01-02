use crate::io::SeekFrom;
use crate::orphan::parse::{scan_orphan_file, walk_legacy_chain};
use crate::orphan::plan::OrphanPlan;
use crate::orphan::release_inodes;

use super::{
    BlockOverlay, Ext, ExtError, FastCommitPlan, FastCommitPosition, FastCommitStop,
    FastCommitTagCounts, FastCommitWarning, FastCommitWarningKind, Mutator, MutatorError,
    OrphanOverlayDelta, Read, Result, ScanResult, Seek, SortedSet, Vec, WARNING_CAP,
};

pub(crate) fn merge_delta_into_overlay(
    overlay: &mut BlockOverlay,
    delta: OrphanOverlayDelta,
) -> Result<()> {
    for (block, content) in delta.blocks {
        overlay.blocks.insert(block, content)?;
    }
    if let Some(sb_host) = delta.sb_host_override {
        overlay.sb_host_block_content = sb_host;
    }
    Ok(())
}

pub(super) fn merge_tag_counts(dst: &mut FastCommitTagCounts, src: &FastCommitTagCounts) {
    dst.head += src.head;
    dst.pad += src.pad;
    dst.inode += src.inode;
    dst.creat += src.creat;
    dst.link += src.link;
    dst.unlink += src.unlink;
    dst.add_range += src.add_range;
    dst.del_range += src.del_range;
}

pub(super) fn push_warning_capped(plan: &mut FastCommitPlan, warning: FastCommitWarning) {
    if let Some(existing) = plan
        .warnings
        .iter_mut()
        .find(|existing| same_aggregation_key(existing, &warning))
    {
        existing.occurrences += warning.occurrences;
        return;
    }
    if plan.warnings.len() >= WARNING_CAP {
        plan.warnings_truncated = true;
        return;
    }
    plan.warnings.push(warning);
}

pub(super) fn same_aggregation_key(a: &FastCommitWarning, b: &FastCommitWarning) -> bool {
    use FastCommitWarningKind::{
        DirectoryReplayFailed, FinalizerExtentWalkFailed, InodeOutOfRange, LogicalRangeInvalid,
        PhysicalBlockOutOfRange, UnlinkTargetMissing,
    };
    match (&a.kind, &b.kind) {
        (InodeOutOfRange { inum: x }, InodeOutOfRange { inum: y })
        | (PhysicalBlockOutOfRange { inum: x, .. }, PhysicalBlockOutOfRange { inum: y, .. })
        | (LogicalRangeInvalid { inum: x, .. }, LogicalRangeInvalid { inum: y, .. })
        | (FinalizerExtentWalkFailed { inum: x }, FinalizerExtentWalkFailed { inum: y }) => x == y,
        (
            DirectoryReplayFailed {
                parent_inum: pa,
                reason: ra,
            },
            DirectoryReplayFailed {
                parent_inum: pb,
                reason: rb,
            },
        ) => pa == pb && ra == rb,
        (
            UnlinkTargetMissing {
                parent_inum: pa,
                child_inum: ca,
            },
            UnlinkTargetMissing {
                parent_inum: pb,
                child_inum: cb,
            },
        ) => pa == pb && ca == cb,
        _ => false,
    }
}

pub(super) fn propagate_scan_stop(plan: &mut FastCommitPlan, scan: &ScanResult) {
    if plan.stop.is_none()
        && let Some(stop) = scan.stop.as_ref()
    {
        plan.stop = Some(clone_stop(stop));
    }
}

pub(super) fn clone_stop(stop: &FastCommitStop) -> FastCommitStop {
    FastCommitStop {
        position: stop.position,
        last_committed_tid: stop.last_committed_tid,
        reason: stop.reason,
    }
}

pub(crate) fn mutator_error_to_ext(err: MutatorError) -> ExtError {
    match err {
        MutatorError::Ext(err) => err,
        MutatorError::BigallocClusterOverlap { inode, .. } => {
            ExtError::InvalidExtentHeader { inode }
        }
    }
}

/// Pass-C: reconcile allocation bitmaps for every inode modified by committed
/// fast-commit transactions, as `ext4_fc_replay_inode` and the `iput` of a removed
/// inode do. A removed inode on a list of orphans stays there. The returned mutator is finalized and merged by
/// the caller after this pass.
pub(crate) fn finalize_pass<'a, T: Read + Seek>(
    ext: &'a Ext,
    reader: &mut T,
    mut mutator: Mutator<'a>,
    modified_inodes: &SortedSet<u32>,
    plan: &mut FastCommitPlan,
) -> Result<Mutator<'a>> {
    let orphans = orphans(ext, reader)?;
    'inode: for &inum in modified_inodes {
        let inode = match ext.inode(reader, inum) {
            Ok(inode) => inode,
            Err(error @ (ExtError::Io(_) | ExtError::OutOfMemory)) => return Err(error),
            Err(_) => {
                push_finalizer_extent_walk_failed(plan, inum);
                continue;
            }
        };

        let used = if inode.links_count() > 0 {
            mutator.mark_inode_used(reader, inum, inode.is_directory())
        } else if orphans.contains(&inum) {
            continue;
        } else {
            // The records have no time, and zero means that the inode is in use.
            let time = u32::try_from(inode.ctime().seconds).unwrap_or(1).max(1);
            release_inodes(ext, reader, &mut mutator, &[inum], time).map_err(MutatorError::Ext)
        };
        match used {
            Ok(()) if inode.links_count() > 0 => {}
            Ok(()) => continue,
            Err(MutatorError::Ext(error @ (ExtError::Io(_) | ExtError::OutOfMemory))) => {
                return Err(error);
            }
            Err(_) => {
                push_finalizer_extent_walk_failed(plan, inum);
                continue;
            }
        }

        if inode
            .flags()
            .contains(crate::inode::InodeFlags::INLINE_DATA_FL)
        {
            continue;
        }
        if !inode.flags().contains(crate::inode::InodeFlags::EXTENTS_FL) {
            push_finalizer_extent_walk_failed(plan, inum);
            continue;
        }

        let i_block = inode.i_block();
        let generation = inode.generation();
        let mut allocations = Vec::new();
        match crate::extent::collect_tagged_extent_blocks_into(
            ext,
            reader,
            inum,
            generation,
            &i_block,
            &mut allocations,
        ) {
            Ok(()) => {}
            Err(error @ (ExtError::Io(_) | ExtError::OutOfMemory)) => return Err(error),
            Err(_) => {
                push_finalizer_extent_walk_failed(plan, inum);
                continue;
            }
        }

        if allocations.iter().any(|&allocation| {
            let (pblk, len) = allocation_physical_range(allocation);
            allocation_range_invalid(ext, pblk, len)
        }) {
            push_finalizer_extent_walk_failed(plan, inum);
            continue;
        }

        for allocation in allocations {
            let (pblk, len) = allocation_physical_range(allocation);
            let changed = match mutator.mark_block_range_allocated(reader, pblk, len) {
                Ok(changed) => changed,
                Err(MutatorError::Ext(error @ (ExtError::Io(_) | ExtError::OutOfMemory))) => {
                    return Err(error);
                }
                Err(_) => {
                    push_finalizer_extent_walk_failed(plan, inum);
                    continue 'inode;
                }
            };
            plan.allocation_units_marked_allocated += u64::from(changed);
        }
    }

    Ok(mutator)
}

/// The inodes that the orphan replay frees or cuts.
fn orphans<T: Read + Seek>(ext: &Ext, reader: &mut T) -> Result<SortedSet<u32>> {
    let (host, offset) = ext.superblock_host();
    let mut head = [0; 4];
    let place = host * u64::from(ext.block_size()) + offset as u64 + 0xE8;
    reader.seek(SeekFrom::Start(place))?;
    reader.read_exact(&mut head)?;
    let mut plan = OrphanPlan::default();
    walk_legacy_chain(ext, reader, u32::from_le_bytes(head), &mut plan)?;
    scan_orphan_file(ext, reader, &mut plan)?;
    let mut orphans = SortedSet::new();
    orphans.extend(plan.legacy.iter().map(|entry| entry.inode))?;
    orphans.extend(plan.orphan_file.iter().map(|entry| entry.inode))?;
    Ok(orphans)
}

pub(super) fn allocation_physical_range(allocation: crate::extent::ExtentAllocation) -> (u64, u32) {
    match allocation {
        crate::extent::ExtentAllocation::Data {
            physical_start,
            block_len,
            ..
        } => (physical_start, block_len),
        crate::extent::ExtentAllocation::IndexBlock(block) => (block, 1),
    }
}

pub(super) fn allocation_range_invalid(ext: &Ext, pblk: u64, len: u32) -> bool {
    if len == 0 || pblk < u64::from(ext.first_data_block) {
        return true;
    }
    let Some(end) = pblk.checked_add(u64::from(len)) else {
        return true;
    };
    pblk >= ext.blocks_count || end > ext.blocks_count
}

pub(super) fn push_finalizer_extent_walk_failed(plan: &mut FastCommitPlan, inum: u32) {
    push_warning_capped(
        plan,
        FastCommitWarning {
            position: FastCommitPosition {
                fc_block: 0,
                block_offset: 0,
                fs_byte_offset: 0,
            },
            current_tid: None,
            kind: FastCommitWarningKind::FinalizerExtentWalkFailed { inum },
            occurrences: 1,
        },
    );
}
