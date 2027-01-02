//! Removes a range of logical blocks from an extent tree.

use super::{
    DeleteIndexParams, DeleteIndexState, DeleteNodeEdit, ExtError, ExtentSurgeon,
    ExtentSurgeryOutcome, GrowResult, IndexRecord, LeafLocation, LogicalDeleteRange, MutatorError,
    PlannedFree, PlannedFreeKind, Read, Result, RightmostChildEnd, Seek, SurgeryError,
    SurgeryResult, Vec, checked_header, delete_from_leaf, empty_inline_leaf_root, index_records,
    leaf_records, logical_end, logical_range_len_for_outcome, mutator_error_to_ext,
    rewrite_index_records, surgery_error_to_outcome, try_push, try_to_vec,
    validate_bigalloc_del_frees, validate_child_range, validate_index_order, validate_leaf_order,
    validate_node_header,
};

impl<T: Read + Seek> ExtentSurgeon<'_, '_, T> {
    pub(crate) fn del_range(
        &mut self,
        inum: u32,
        lblk_start: u32,
        lblk_end_inclusive: u32,
    ) -> Result<ExtentSurgeryOutcome> {
        if lblk_start > lblk_end_inclusive || lblk_end_inclusive.checked_add(1).is_none() {
            return Ok(ExtentSurgeryOutcome::LogicalRangeInvalid {
                lblk: lblk_start,
                len: logical_range_len_for_outcome(lblk_start, lblk_end_inclusive),
            });
        }
        let range = LogicalDeleteRange {
            start: lblk_start,
            end_exclusive: lblk_end_inclusive + 1,
        };

        let (i_block, generation) = self.inode_root(inum)?;

        let edit = match self.delete_node(
            inum,
            generation,
            &i_block,
            None,
            range,
            self.ext.blocks_per_cluster(),
        ) {
            Ok(edit) => edit,
            Err(SurgeryError::RequiresMetadataAllocation) => {
                // A punch-hole that splits one extent overflowed the leaf.
                // Split that leaf (`ext4_ext_create_new_leaf`) so the extra
                // record fits, then retry the delete against the grown tree.
                match self.grow_for_add(inum, generation, &i_block, range.start)? {
                    GrowResult::Grown => {}
                    GrowResult::Halt(outcome) => return Ok(outcome),
                }
                return self.del_range_after_grow(inum, generation, range);
            }
            Err(err) => return surgery_error_to_outcome(err),
        };

        self.apply_delete_edit(inum, generation, edit)
    }

    /// Re-run a `DEL_RANGE` delete after a tree grow added the leaf capacity the
    /// punch-hole split required.
    fn del_range_after_grow(
        &mut self,
        inum: u32,
        generation: u32,
        range: LogicalDeleteRange,
    ) -> Result<ExtentSurgeryOutcome> {
        let (i_block, _) = self.inode_root(inum)?;
        let edit = match self.delete_node(
            inum,
            generation,
            &i_block,
            None,
            range,
            self.ext.blocks_per_cluster(),
        ) {
            Ok(edit) => edit,
            // One grow always provides enough room for the single split record.
            Err(SurgeryError::RequiresMetadataAllocation) => {
                return Ok(ExtentSurgeryOutcome::RequiresMetadataAllocation);
            }
            Err(err) => return surgery_error_to_outcome(err),
        };
        self.apply_delete_edit(inum, generation, edit)
    }

    /// Materialize a `DeleteNodeEdit`: validate bigalloc frees, free physical
    /// runs, patch external nodes and the inline root.
    fn apply_delete_edit(
        &mut self,
        inum: u32,
        generation: u32,
        edit: DeleteNodeEdit,
    ) -> Result<ExtentSurgeryOutcome> {
        if let Err(err) = validate_bigalloc_del_frees(&edit, self.ext.blocks_per_cluster()) {
            return surgery_error_to_outcome(err);
        }

        let tree_changed = edit.changed || !edit.patches.is_empty() || !edit.free_ranges.is_empty();
        if !tree_changed {
            return Ok(ExtentSurgeryOutcome::Applied);
        }

        let end_block_exclusive = edit.end_block_exclusive;
        for free in edit.free_ranges {
            let freed = self
                .mutator
                .mark_block_range_free(self.fs, free.pblk, free.len)
                .map_err(mutator_error_to_ext)?;
            self.allocation_units_freed = self.allocation_units_freed.saturating_add(freed);
        }
        for (block, bytes) in &edit.patches {
            self.patch_node(inum, generation, LeafLocation::ExternalBlock(*block), bytes)?;
        }
        if edit.changed {
            let root = edit
                .bytes
                .as_deref()
                .ok_or(ExtError::InvalidExtentHeader { inode: inum })?;
            self.patch_node(inum, generation, LeafLocation::InlineRoot, root)?;
        }

        Ok(ExtentSurgeryOutcome::AppliedNeedsShrink {
            end_block_exclusive,
        })
    }

    /// Lower `i_size` to the byte offset represented by the post-delete
    /// exclusive logical extent end. Empty files pass `0` and truncate to zero.
    pub(crate) fn shrink_inode(&mut self, inum: u32, end_block_exclusive: u32) -> Result<()> {
        let target_size = u64::from(end_block_exclusive)
            .checked_mul(u64::from(self.ext.block_size()))
            .ok_or(ExtError::InvalidInode {
                inode: inum,
                reason: "shrink target size overflows",
            })?;

        let inode_bytes = self
            .mutator
            .current_inode_bytes(self.fs, inum)
            .map_err(mutator_error_to_ext)?;
        if inode_bytes.len() < 0x70 {
            return Err(ExtError::InvalidInode {
                inode: inum,
                reason: "too short",
            });
        }

        let size_lo = u32::from_le_bytes(inode_bytes[0x04..0x08].try_into().expect("len 4"));
        let size_hi = u32::from_le_bytes(inode_bytes[0x6C..0x70].try_into().expect("len 4"));
        let current_size = u64::from(size_lo) | (u64::from(size_hi) << 32);
        if current_size <= target_size {
            return Ok(());
        }

        self.mutator
            .patch_inode_scratch(self.fs, inum, |inode_bytes| {
                if inode_bytes.len() < 0x70 {
                    return Err(MutatorError::Ext(ExtError::InvalidInode {
                        inode: inum,
                        reason: "too short",
                    }));
                }
                let size_bytes = target_size.to_le_bytes();
                inode_bytes[0x04..0x08].copy_from_slice(&size_bytes[..4]);
                inode_bytes[0x6C..0x70].copy_from_slice(&size_bytes[4..]);
                Ok(())
            })
            .map_err(mutator_error_to_ext)
    }

    fn delete_index_children(
        &mut self,
        original: &[IndexRecord],
        params: DeleteIndexParams,
    ) -> SurgeryResult<DeleteIndexState> {
        let mut state = DeleteIndexState::default();
        for (index, record) in original.iter().copied().enumerate() {
            let next_logical = original.get(index + 1).map(|next| next.logical);
            let outside_range = params.range.end_exclusive <= record.logical
                || next_logical.is_some_and(|upper| params.range.start >= upper);
            if outside_range {
                if params.blocks_per_cluster > 1 {
                    let child_bytes = self.read_child_node(
                        params.inum,
                        params.generation,
                        record.child,
                        params.depth - 1,
                    )?;
                    let child_end = self.collect_data_ranges_and_logical_end(
                        params.inum,
                        params.generation,
                        &child_bytes,
                        &mut state.surviving_data_ranges,
                        true,
                    )?;
                    state.last_surviving_child_end = RightmostChildEnd::Known(child_end);
                } else {
                    state.last_surviving_child_end = RightmostChildEnd::Unresolved;
                }
                try_push(&mut state.surviving, record)?;
                continue;
            }

            let child_bytes = self.read_child_node(
                params.inum,
                params.generation,
                record.child,
                params.depth - 1,
            )?;
            validate_child_range(&child_bytes, record.logical, next_logical, params.inum)?;
            let mut child_edit = self.delete_node(
                params.inum,
                params.generation,
                &child_bytes,
                Some(record.child),
                params.range,
                params.blocks_per_cluster,
            )?;
            state.free_ranges.append(&mut child_edit.free_ranges);
            state
                .surviving_data_ranges
                .append(&mut child_edit.surviving_data_ranges);
            state.patches.append(&mut child_edit.patches);
            if let Some(child_node) = child_edit.bytes {
                let first_logical = child_edit
                    .first_logical
                    .ok_or(ExtError::InvalidExtentHeader { inode: params.inum })?;
                if child_edit.changed {
                    try_push(&mut state.patches, (record.child, child_node))?;
                }
                try_push(
                    &mut state.surviving,
                    IndexRecord {
                        logical: first_logical,
                        child: record.child,
                    },
                )?;
                state.last_surviving_child_end =
                    RightmostChildEnd::Known(child_edit.end_block_exclusive);
            }
        }
        Ok(state)
    }

    fn finish_index_delete(
        &mut self,
        node: &[u8],
        this_block: Option<u64>,
        max: usize,
        original: &[IndexRecord],
        mut state: DeleteIndexState,
        params: DeleteIndexParams,
    ) -> SurgeryResult<DeleteNodeEdit> {
        if state.surviving.is_empty() {
            if let Some(block) = this_block {
                try_push(
                    &mut state.free_ranges,
                    PlannedFree {
                        pblk: block,
                        len: 1,
                        kind: PlannedFreeKind::Metadata,
                    },
                )?;
                return Ok(DeleteNodeEdit {
                    bytes: None,
                    changed: true,
                    first_logical: None,
                    free_ranges: state.free_ranges,
                    surviving_data_ranges: state.surviving_data_ranges,
                    end_block_exclusive: 0,
                    patches: state.patches,
                });
            }
            return Ok(DeleteNodeEdit {
                bytes: Some(empty_inline_leaf_root(node, params.inum)?),
                changed: true,
                first_logical: None,
                free_ranges: state.free_ranges,
                surviving_data_ranges: state.surviving_data_ranges,
                end_block_exclusive: 0,
                patches: state.patches,
            });
        }

        let end_block_exclusive = match state.last_surviving_child_end {
            RightmostChildEnd::Known(end) => end,
            RightmostChildEnd::Unresolved => {
                let rightmost = state
                    .surviving
                    .last()
                    .ok_or(ExtError::InvalidExtentHeader { inode: params.inum })?;
                let child_bytes = self.read_child_node(
                    params.inum,
                    params.generation,
                    rightmost.child,
                    params.depth - 1,
                )?;
                self.collect_data_ranges_and_logical_end(
                    params.inum,
                    params.generation,
                    &child_bytes,
                    &mut state.surviving_data_ranges,
                    false,
                )?
            }
            RightmostChildEnd::Absent => 0,
        };
        let changed = state.surviving != original;
        let bytes = if changed {
            let mut rewritten_node = try_to_vec(node)?;
            rewrite_index_records(&mut rewritten_node, &state.surviving, max, params.inum)?;
            Some(rewritten_node)
        } else {
            Some(try_to_vec(node)?)
        };
        Ok(DeleteNodeEdit {
            bytes,
            changed,
            first_logical: state.surviving.first().map(|record| record.logical),
            free_ranges: state.free_ranges,
            surviving_data_ranges: state.surviving_data_ranges,
            end_block_exclusive,
            patches: state.patches,
        })
    }

    fn delete_node(
        &mut self,
        inum: u32,
        generation: u32,
        node: &[u8],
        this_block: Option<u64>,
        range: LogicalDeleteRange,
        blocks_per_cluster: u32,
    ) -> SurgeryResult<DeleteNodeEdit> {
        let hdr = checked_header(node, inum)?;
        validate_node_header(node, hdr, inum)?;
        let depth = hdr.eh_depth.get();
        if depth == 0 {
            return delete_from_leaf(node, inum, this_block, range, blocks_per_cluster);
        }

        validate_index_order(node, hdr.eh_entries.get(), inum)?;
        let entries = usize::from(hdr.eh_entries.get());
        if entries == 0 {
            return Err(SurgeryError::Ext(ExtError::InvalidExtentHeader {
                inode: inum,
            }));
        }
        let max = usize::from(hdr.eh_max.get());
        let original = index_records(node, entries, inum)?;
        let params = DeleteIndexParams {
            inum,
            generation,
            depth,
            range,
            blocks_per_cluster,
        };
        let state = self.delete_index_children(&original, params)?;
        self.finish_index_delete(node, this_block, max, &original, state, params)
    }

    pub(super) fn collect_data_ranges_and_logical_end(
        &mut self,
        inum: u32,
        generation: u32,
        node: &[u8],
        ranges: &mut Vec<(u64, u32)>,
        collect_ranges: bool,
    ) -> SurgeryResult<u32> {
        let hdr = checked_header(node, inum)?;
        validate_node_header(node, hdr, inum)?;
        let depth = hdr.eh_depth.get();
        let entries = usize::from(hdr.eh_entries.get());
        if depth == 0 {
            validate_leaf_order(node, entries, inum)?;
            let mut end_block_exclusive = 0;
            for record in leaf_records(node, entries, inum)? {
                if collect_ranges {
                    try_push(ranges, (record.pblk, u32::from(record.len)))?;
                }
                end_block_exclusive = end_block_exclusive.max(logical_end(record, inum)?);
            }
            return Ok(end_block_exclusive);
        }

        if entries == 0 {
            return Err(SurgeryError::Ext(ExtError::InvalidExtentHeader {
                inode: inum,
            }));
        }
        validate_index_order(node, hdr.eh_entries.get(), inum)?;
        let mut end_block_exclusive = 0;
        // The last child has the end.
        let first = if collect_ranges { 0 } else { entries - 1 };
        for record in index_records(node, entries, inum)?.drain(first..) {
            let child_bytes = self.read_child_node(inum, generation, record.child, depth - 1)?;
            end_block_exclusive =
                end_block_exclusive.max(self.collect_data_ranges_and_logical_end(
                    inum,
                    generation,
                    &child_bytes,
                    ranges,
                    collect_ranges,
                )?);
        }
        Ok(end_block_exclusive)
    }
}
