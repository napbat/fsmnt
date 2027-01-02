use fsmnt_parser_core::bytes::le_u16;
use fsmnt_parser_core::memory::{try_collect, try_to_vec, try_zeroed};

use super::{
    AllocationKind, AllocationRun, BlockClass, Box, CurrentDirInode, DirLeafAppendCtx, ExtError,
    GroupTally, Mutator, MutatorError, MutatorResult, Read, Seek, SortedMap, SortedSet,
    aligned_dir_entry_len, allocation_units_per_group, apply_dir_append_slot,
    apply_dir_remove_slot, apply_group_tally, apply_sb_tallies, find_dir_append_slot,
    find_dir_remove_slot, mark_bitmap_bits, project_block_range_to_alloc_units,
    recompute_block_checksums, recompute_group_descriptor_checksums, refresh_dir_tail_checksum,
    resolve_dir_logical_block, validate_dir_tail_checksum, write_desc_u16, write_desc_u32_split,
};

#[cfg(test)]
use super::Ext;

/// The inode bitmap of the group has never been written.
pub(super) const BG_INODE_UNINIT: u16 = 0x0001;
/// The block bitmap of the group has never been written.
pub(super) const BG_BLOCK_UNINIT: u16 = 0x0002;

impl Mutator<'_> {
    /// Locate `(block_num, byte_offset_within_block, inode_size)` for `inum`.
    /// Mirrors `apply::inode_block_and_offset` but also returns `inode_size`.
    pub(super) fn inode_table_slot(&self, inum: u32) -> MutatorResult<(u64, usize, usize)> {
        if inum == 0 || inum > self.ext.inodes_count {
            return Err(MutatorError::Ext(ExtError::InodeOutOfRange { inode: inum }));
        }
        let group = self.group_of_inode(inum);
        let index_in_group = u64::from((inum - 1) % self.ext.inodes_per_group);
        let inode_size = u64::from(self.ext.inode_size());
        let byte_in_table = index_in_group * inode_size;
        let block_size = u64::from(self.ext.block_size());
        let table_block = self.groups[group as usize].inode_table;
        let block = table_block + byte_in_table / block_size;
        let offset_in_block = usize::try_from(byte_in_table % block_size)
            .expect("the test fixture value fits in usize");
        Ok((
            block,
            offset_in_block,
            usize::try_from(inode_size).expect("the test fixture value fits in usize"),
        ))
    }

    pub(super) fn group_of_inode(&self, inum: u32) -> u32 {
        (inum - 1) / self.ext.inodes_per_group
    }

    pub(crate) fn current_inode_bytes<T: Read + Seek>(
        &self,
        fs: &mut T,
        inum: u32,
    ) -> MutatorResult<Box<[u8]>> {
        let (block, offset, size) = self.inode_table_slot(inum)?;
        if let Some(scratch) = self.blocks.get(&block) {
            let bytes = try_to_vec(&scratch.content[offset..offset + size])?;
            return Ok(bytes.into_boxed_slice());
        }

        let block_offset = block
            .checked_mul(u64::from(self.ext.block_size()))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block }))?;
        let byte_offset = block_offset
            .checked_add(offset as u64)
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block }))?;
        let mut inode_bytes = try_zeroed(size)?.into_boxed_slice();
        fs.seek(crate::io::SeekFrom::Start(byte_offset))
            .map_err(ExtError::Io)?;
        fs.read_exact(&mut inode_bytes).map_err(ExtError::Io)?;
        Ok(inode_bytes)
    }

    /// Drop the inode table scratch containing `inum` if the whole block is
    /// byte-identical to the backing overlay. This is used after compensating
    /// updates that make an inode-table scratch net-neutral.
    pub(crate) fn prune_inode_table_block_if_unchanged<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        inum: u32,
    ) -> MutatorResult<bool> {
        let (block, _, _) = self.inode_table_slot(inum)?;
        let Some(scratch) = self.blocks.get(&block) else {
            return Ok(false);
        };
        if !matches!(scratch.class, BlockClass::InodeTable { .. }) {
            return Ok(false);
        }

        let byte_offset = block
            .checked_mul(u64::from(self.ext.block_size()))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block }))?;
        let mut backing = try_zeroed(self.ext.block_size() as usize)?;
        fs.seek(crate::io::SeekFrom::Start(byte_offset))
            .map_err(ExtError::Io)?;
        fs.read_exact(&mut backing).map_err(ExtError::Io)?;

        if scratch.content.as_ref() == backing.as_slice() {
            self.blocks.remove(&block);
            return Ok(true);
        }
        Ok(false)
    }

    /// Return the current full-block bytes for `block`, preferring already
    /// staged scratch over the backing overlay. The boolean is true when the
    /// bytes came from scratch.
    pub(crate) fn current_block_bytes<T: Read + Seek>(
        &self,
        fs: &mut T,
        block: u64,
    ) -> MutatorResult<(Box<[u8]>, bool)> {
        if let Some(scratch) = self.blocks.get(&block) {
            return Ok((try_to_vec(&scratch.content)?.into_boxed_slice(), true));
        }
        if block >= self.ext.blocks_count {
            return Err(MutatorError::Ext(ExtError::BlockOutOfRange { block }));
        }

        let byte_offset = block
            .checked_mul(u64::from(self.ext.block_size()))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block }))?;
        let mut block_bytes = try_zeroed(self.ext.block_size() as usize)?.into_boxed_slice();
        fs.seek(crate::io::SeekFrom::Start(byte_offset))
            .map_err(ExtError::Io)?;
        fs.read_exact(&mut block_bytes).map_err(ExtError::Io)?;
        Ok((block_bytes, false))
    }

    pub(crate) fn current_dir_inode<T: Read + Seek>(
        &self,
        fs: &mut T,
        inum: u32,
    ) -> MutatorResult<CurrentDirInode> {
        let inode_bytes = self.current_inode_bytes(fs, inum)?;
        CurrentDirInode::parse(inum, &inode_bytes)
    }

    /// Resolve directory-relative `logical` block to a physical block,
    /// honouring already-staged extent-tree edits. Exposed for htree
    /// directory surgery, which navigates directory-logical blocks.
    pub(crate) fn resolve_dir_block<T: Read + Seek>(
        &self,
        fs: &mut T,
        dir: &CurrentDirInode,
        logical: u32,
    ) -> MutatorResult<u64> {
        resolve_dir_logical_block(self.ext, &mut self.view(fs), dir, logical)
    }

    /// Append one entry to a linear directory block (`physical`), splitting
    /// the trailing entry's `rec_len` slack. Returns `false` when the block
    /// has no room. Exposed for htree leaf maintenance.
    pub(crate) fn dir_leaf_append<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        ctx: DirLeafAppendCtx<'_>,
        physical: u64,
    ) -> MutatorResult<bool> {
        let has_filetype = self.ext.has_filetype();
        let checksum_seed = self.ext.checksum_seed();
        let required_len = aligned_dir_entry_len(ctx.name.len()).ok_or(MutatorError::Ext(
            ExtError::InvalidDirectoryEntry {
                inode: ctx.parent_inum,
                offset: 0,
            },
        ))?;
        let (block, _) = self.current_block_bytes(fs, physical)?;
        validate_dir_tail_checksum(
            checksum_seed,
            ctx.parent_inum,
            ctx.parent_generation,
            &block,
        )?;
        let Some(slot) = find_dir_append_slot(&block, has_filetype, ctx.parent_inum, required_len)?
        else {
            return Ok(false);
        };
        let parent_inum = ctx.parent_inum;
        let parent_generation = ctx.parent_generation;
        self.patch_directory_block(fs, physical, parent_inum, |dir_block| {
            apply_dir_append_slot(
                dir_block,
                slot,
                ctx.child_inum,
                ctx.name,
                ctx.file_type,
                has_filetype,
                parent_inum,
            )?;
            refresh_dir_tail_checksum(checksum_seed, parent_inum, parent_generation, dir_block);
            Ok(())
        })?;
        Ok(true)
    }

    /// Remove one entry from a linear directory block (`physical`). Returns
    /// `false` when the name+inode pair is not present. Exposed for htree
    /// leaf maintenance.
    pub(crate) fn dir_leaf_remove<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        parent_inum: u32,
        parent_generation: u32,
        child_inum: u32,
        name: &[u8],
        physical: u64,
    ) -> MutatorResult<bool> {
        let has_filetype = self.ext.has_filetype();
        let checksum_seed = self.ext.checksum_seed();
        let (block, _) = self.current_block_bytes(fs, physical)?;
        validate_dir_tail_checksum(checksum_seed, parent_inum, parent_generation, &block)?;
        let Some(slot) = find_dir_remove_slot(&block, has_filetype, parent_inum, child_inum, name)?
        else {
            return Ok(false);
        };
        self.patch_directory_block(fs, physical, parent_inum, |dir_block| {
            apply_dir_remove_slot(dir_block, slot, parent_inum)?;
            refresh_dir_tail_checksum(checksum_seed, parent_inum, parent_generation, dir_block);
            Ok(())
        })?;
        Ok(true)
    }

    /// Clear the inode-bitmap bit for `inum` on scratch. Tallies the
    /// decrement for the containing group (plus `dirs_freed` when
    /// `was_dir`). Bits already clear are silent no-ops — no tally
    /// increment. Locates the bitmap block via the group descriptor, so
    /// callers do not need to pre-seed.
    pub(crate) fn clear_inode_bitmap_bit<T: Read + Seek>(
        &mut self,
        overlay: &mut T,
        inum: u32,
        was_dir: bool,
    ) -> MutatorResult<()> {
        if inum == 0 || u64::from(inum) > u64::from(self.ext.inodes_count) {
            return Err(MutatorError::Ext(ExtError::InodeOutOfRange { inode: inum }));
        }
        let group = self.group_of_inode(inum);
        let index_in_group = (inum - 1) % self.ext.inodes_per_group;
        let bitmap_block = self
            .groups
            .get(group as usize)
            .ok_or(MutatorError::Ext(ExtError::InodeOutOfRange { inode: inum }))?
            .inode_bitmap;
        let scratch = self.seed_block(overlay, bitmap_block, BlockClass::InodeBitmap { group })?;

        let byte = (index_in_group / 8) as usize;
        let bit = (index_in_group % 8) as u8;
        let mask = 1u8 << bit;
        if scratch.content[byte] & mask != 0 {
            scratch.content[byte] &= !mask;
            let tally = self
                .group_tallies
                .get_or_insert_with(group, GroupTally::default)?;
            tally.inodes_freed = tally.inodes_freed.saturating_add(1);
            if was_dir {
                tally.dirs_freed = tally.dirs_freed.saturating_add(1);
            }
            self.total_inodes_freed = self.total_inodes_freed.saturating_add(1);
        }
        Ok(())
    }

    /// Free the physical allocations described by `runs`. Clears block /
    /// cluster bitmap bits, tallies per-group cluster decrements, updates
    /// `total_clusters_freed`. Idempotent: already-clear bits are silent
    /// no-ops.
    ///
    /// On bigalloc filesystems, additionally verifies that no two `Data`
    /// allocations in `runs` map to the same physical cluster from
    /// different logical cluster slots — returns
    /// `MutatorError::BigallocClusterOverlap` on conflict. `Metadata`
    /// runs skip the overlap check but still participate in cluster
    /// accounting.
    ///
    /// `inode` is used as the inode witness in overlap errors; it has no
    /// semantic effect on successful frees.
    pub(crate) fn free_allocations<T: Read + Seek>(
        &mut self,
        overlay: &mut T,
        inode: u32,
        runs: &[AllocationRun],
    ) -> MutatorResult<()> {
        if self.live.is_some() {
            // A writer has no clusters, and it checks that each block is in use.
            for run in runs {
                self.mark_block_range_free(overlay, run.physical_start, run.block_len)?;
            }
            return Ok(());
        }
        let blocks_per_cluster = u64::from(self.ext.blocks_per_cluster);
        let first_data_block = u64::from(self.ext.first_data_block);

        // Pass 1: detect Data-run logical-cluster overlaps; collect unique clusters.
        let mut cluster_owners: SortedMap<u64, (u64, u64)> = SortedMap::new();
        let mut clusters_to_free: SortedMap<u64, u64> = SortedMap::new();

        for run in runs {
            for off in 0..u64::from(run.block_len) {
                let phys = run
                    .physical_start
                    .checked_add(off)
                    .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange {
                        block: run.physical_start,
                    }))?;
                if phys >= self.ext.blocks_count {
                    return Err(MutatorError::Ext(ExtError::BlockOutOfRange { block: phys }));
                }
                let phys_rel = phys
                    .checked_sub(first_data_block)
                    .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block: phys }))?;
                let cluster = phys_rel / blocks_per_cluster;
                match run.kind {
                    AllocationKind::Data {
                        logical_cluster_start,
                    } => {
                        let logical_cluster = logical_cluster_start
                            .checked_add(off / blocks_per_cluster)
                            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block: phys }))?;
                        if let Some(&(existing_lc, existing_block)) = cluster_owners.get(&cluster) {
                            if existing_lc != logical_cluster {
                                return Err(MutatorError::BigallocClusterOverlap {
                                    inode,
                                    cluster,
                                    first_block: existing_block,
                                    second_block: phys,
                                });
                            }
                        } else {
                            cluster_owners.insert(cluster, (logical_cluster, phys))?;
                        }
                    }
                    AllocationKind::Metadata => {}
                }
                clusters_to_free.get_or_insert_with(cluster, || phys)?;
            }
        }

        // Pass 2: for each unique cluster, clear the bitmap bit and tally.
        for repr_block in clusters_to_free.into_values() {
            let freed = self.mark_block_range_free(overlay, repr_block, 1)?;
            self.total_clusters_freed += u64::from(freed);
        }

        Ok(())
    }

    /// Mark `block_len` filesystem blocks at physical block `pblk` as free in
    /// the block bitmap. Returns the number of allocation units that actually
    /// changed state.
    pub(crate) fn mark_block_range_free<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        pblk: u64,
        block_len: u32,
    ) -> MutatorResult<u32> {
        self.mark_block_range_state(fs, pblk, block_len, false)
    }

    /// Mark `block_len` filesystem blocks at physical block `pblk` as allocated
    /// in the block bitmap. Returns the number of allocation units that actually
    /// changed state.
    pub(crate) fn mark_block_range_allocated<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        pblk: u64,
        block_len: u32,
    ) -> MutatorResult<u32> {
        self.mark_block_range_state(fs, pblk, block_len, true)
    }

    fn mark_block_range_state<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        pblk: u64,
        block_len: u32,
        alloc: bool,
    ) -> MutatorResult<u32> {
        let first_data_block = u64::from(self.ext.first_data_block);
        if pblk < first_data_block {
            return Err(MutatorError::Ext(ExtError::BlockOutOfRange { block: pblk }));
        }
        if block_len == 0 {
            return Ok(0);
        }
        let end_block = pblk
            .checked_add(u64::from(block_len))
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block: pblk }))?;
        if pblk >= self.ext.blocks_count || end_block > self.ext.blocks_count {
            return Err(MutatorError::Ext(ExtError::BlockOutOfRange {
                block: end_block,
            }));
        }

        let ratio = u64::from(self.ext.blocks_per_cluster).max(1);
        let (mut alloc_unit, total_count) =
            project_block_range_to_alloc_units(pblk, block_len, ratio, first_data_block)?;
        let clusters_per_group = allocation_units_per_group(self.ext, ratio)?;
        let end_alloc_unit = alloc_unit
            .checked_add(total_count)
            .ok_or(MutatorError::Ext(ExtError::BlockOutOfRange { block: pblk }))?;

        let mut changed_total = 0u32;
        while alloc_unit < end_alloc_unit {
            let group = u32::try_from(alloc_unit / clusters_per_group)
                .expect("the test fixture value fits in u32");
            let group_start = u64::from(group) * clusters_per_group;
            let group_end = group_start.saturating_add(clusters_per_group);
            let run_end = end_alloc_unit.min(group_end);
            let count = run_end - alloc_unit;

            if group as usize >= self.groups.len() {
                return Err(MutatorError::Ext(ExtError::BlockOutOfRange { block: pblk }));
            }
            self.ensure_block_group_initialized(fs, group)?;

            let block_bitmap = self.groups[group as usize].block_bitmap;
            let class = BlockClass::BlockBitmap { group };
            let bit_start = alloc_unit - group_start;
            if !alloc {
                let block = first_data_block + alloc_unit * ratio;
                self.note_free(fs, group, block, count * ratio)?;
            }
            let scratch = self.seed_block(fs, block_bitmap, class)?;
            let changed = mark_bitmap_bits(&mut scratch.content, bit_start, count, alloc)?;
            if self.live.is_some() && u64::from(changed) != count {
                return Err(MutatorError::Ext(ExtError::InvalidGroupDescriptor {
                    group,
                    reason: "its block bitmap disagrees with the files",
                }));
            }

            if changed > 0 {
                let units = u64::from(changed);
                let tally = self
                    .group_tallies
                    .get_or_insert_with(group, GroupTally::default)?;
                let (in_group, total) = if alloc {
                    (
                        &mut tally.clusters_allocated,
                        &mut self.total_clusters_allocated,
                    )
                } else {
                    (&mut tally.clusters_freed, &mut self.total_clusters_freed)
                };
                *in_group = in_group.saturating_add(units);
                // The replay of a fast commit does not change the superblock.
                if self.live.is_some() {
                    *total = total.saturating_add(units);
                }
                changed_total = changed_total.saturating_add(changed);
            }

            alloc_unit = run_end;
        }

        Ok(changed_total)
    }

    pub(super) fn ensure_block_group_initialized<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        group: u32,
    ) -> MutatorResult<()> {
        let Some(gdp) = self.groups.get(group as usize) else {
            return Err(MutatorError::Ext(ExtError::BlockOutOfRange {
                block: u64::from(group) * u64::from(self.ext.blocks_per_group),
            }));
        };
        if gdp.flags & BG_BLOCK_UNINIT == 0 {
            return Ok(());
        }
        if self.initialized_block_groups.contains(&group) {
            return Ok(());
        }
        // A replay can know newer descriptors than `groups`.
        if self.group_flags(fs, group)? & BG_BLOCK_UNINIT == 0 {
            return Ok(());
        }

        let block_bitmap = gdp.block_bitmap;
        let initialized_free = crate::block_group::free_clusters_after_init(self.ext, group, gdp)?;
        let mut reserved_units = SortedSet::new();
        crate::block_group::reserve_metadata_allocation_units(
            self.ext,
            group,
            gdp,
            &mut reserved_units,
        )?;
        let real_units = crate::block_group::allocation_units_in_group(self.ext, group);
        let bitmap_scratch =
            self.seed_block(fs, block_bitmap, BlockClass::BlockBitmap { group })?;
        bitmap_scratch.content.fill(0);
        for unit in reserved_units {
            mark_bitmap_bits(&mut bitmap_scratch.content, unit, 1, true)?;
        }
        let bitmap_bits = (bitmap_scratch.content.len() * 8) as u64;
        if real_units < bitmap_bits {
            mark_bitmap_bits(
                &mut bitmap_scratch.content,
                real_units,
                bitmap_bits - real_units,
                true,
            )?;
        }

        self.patch_group_descriptor(fs, group, |desc_bytes| {
            let flags = le_u16(desc_bytes, 0x12) & !BG_BLOCK_UNINIT;
            write_desc_u16(desc_bytes, 0x12, flags);
            let high = (desc_bytes.len() >= 64).then_some(0x2C);
            write_desc_u32_split(desc_bytes, 0x0C, high, initialized_free);
        })?;
        self.initialized_block_groups.insert(group)?;
        Ok(())
    }

    /// Allocate one free metadata block, marking it allocated in the block
    /// bitmap scratch. Scans block groups starting from `near_inum`'s group,
    /// then outward, for locality. On bigalloc the unit is a cluster and the
    /// returned physical block is cluster-aligned. Returns the physical block
    /// number; the caller is expected to immediately overwrite the block's
    /// content via `patch_extent_block` (or similar). The allocation is staged
    /// in scratch only, so it rolls back when the mutator is dropped.
    pub(crate) fn allocate_metadata_block<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        near_inum: u32,
    ) -> MutatorResult<u64> {
        let group = if near_inum == 0 || near_inum > self.ext.inodes_count {
            0
        } else {
            self.group_of_inode(near_inum)
        };
        let goal = u64::from(self.ext.first_data_block)
            + u64::from(group) * u64::from(self.ext.blocks_per_group);
        let (block, _) = self.allocate_run(fs, goal, 1, u64::MAX)?;
        Ok(block)
    }

    /// Consume the mutator. Materializes accumulated tallies into group-
    /// descriptor and sb-host scratch, then recomputes every required
    /// checksum. Returns the composed delta; `sb_host_override` is
    /// populated only when `patch_superblock_bytes` was called or when
    /// free-count tallies produced sb changes (`total_clusters_freed > 0`
    /// or `total_inodes_freed > 0`).
    pub(crate) fn finalize<T: Read + Seek>(
        mut self,
        overlay: &mut T,
    ) -> MutatorResult<crate::orphan::plan::OrphanOverlayDelta> {
        self.settle(overlay)?;
        let sb_host_override = self.sb_host_scratch.filter(|_| self.sb_dirty);
        let blocks = self.blocks.into_iter().map(|(k, v)| (k, v.content));
        let blocks = SortedMap::from_sorted(try_collect(blocks)?);

        Ok(crate::orphan::plan::OrphanOverlayDelta {
            blocks,
            sb_host_override,
        })
    }

    /// Puts the tallies in the descriptors and the superblock, and computes
    /// all checksums. Returns the groups whose descriptors changed.
    pub(super) fn settle<T: Read + Seek>(
        &mut self,
        overlay: &mut T,
    ) -> MutatorResult<SortedSet<u32>> {
        // Phase 1: collect all groups that need a GDT scratch entry — either
        // because they have a tally change, or because a bitmap scratch paired
        // with this group exists.
        let mut dirty_groups: SortedSet<u32> = SortedSet::new();
        for &group in self.group_tallies.keys() {
            dirty_groups.insert(group)?;
        }
        for scratch in self.blocks.values() {
            match scratch.class {
                BlockClass::BlockBitmap { group } | BlockClass::InodeBitmap { group } => {
                    dirty_groups.insert(group)?;
                }
                _ => {}
            }
        }

        // Snapshot tallies to avoid simultaneous borrows through seed_block.
        let tallies_snapshot: alloc::vec::Vec<(u32, GroupTally)> =
            try_collect(self.group_tallies.iter().map(|(&g, t)| (g, *t)))?;

        // Materialize GDT scratch for each dirty group and apply tally changes.
        let dirty_copy: alloc::vec::Vec<u32> = try_collect(dirty_groups.iter().copied())?;
        for &group in &dirty_copy {
            let (gdt_block, offset_in_block, desc_size) = self.group_desc_slot(group)?;
            let desc_block_nr = group / self.ext.gdt_layout.desc_per_block();
            let class = BlockClass::GroupDescriptor { desc_block_nr };
            self.seed_block(overlay, gdt_block, class)?;
            if let Some(&(_, tally)) = tallies_snapshot.iter().find(|&&(g, _)| g == group) {
                let scratch = self.blocks.get_mut(&gdt_block).expect("just seeded");
                let desc_bytes = &mut scratch.content[offset_in_block..offset_in_block + desc_size];
                apply_group_tally(self.ext, desc_bytes, tally);
            }
        }

        // Phase 2: apply sb totals when any group tally is non-zero.
        let clusters = (self.total_clusters_freed, self.total_clusters_allocated);
        let inodes = (self.total_inodes_freed, self.total_inodes_allocated);
        if clusters != (0, 0) || inodes != (0, 0) {
            apply_sb_tallies(self.ext, self.superblock_scratch()?, clusters, inodes);
            self.sb_dirty = true;
        }

        // Phase 3: per-block checksum recompute.
        recompute_block_checksums(self.ext, &mut self.blocks)?;

        // Phase 4: GDT bitmap-csum updates and per-group bg_checksum recompute.
        recompute_group_descriptor_checksums(self.ext, &mut self.blocks, &dirty_groups)?;

        // Phase 5: superblock checksum.
        if self.sb_dirty && self.ext.has_metadata_csum() {
            // The superblock occupies bytes 1024..2048 of block 0 on filesystems
            // with block_size > 1024, or bytes 0..1024 of block 1 on 1 KiB
            // filesystems. compute_superblock_csum takes exactly 1024 bytes.
            let sb_offset: usize = if self.ext.block_size > 1024 { 1024 } else { 0 };
            let new_sum = {
                let sb_region: &[u8] = &self.superblock_bytes()[sb_offset..sb_offset + 1024];
                let sb_array: &[u8; 1024] = sb_region
                    .try_into()
                    .expect("sb region is exactly 1024 bytes");
                crate::checksum::compute_superblock_csum(sb_array)
            };
            // s_checksum at offset 0x3FC within the 1024-byte superblock.
            let abs = sb_offset + 0x3FC;
            self.superblock_scratch()?[abs..abs + 4].copy_from_slice(&new_sum.to_le_bytes());
        }

        Ok(dirty_groups)
    }

    /// Return `(gdt_block_num, byte_offset_within_block, desc_size_in_bytes)`
    /// for the group descriptor of `group`.
    pub(super) fn group_desc_slot(&self, group: u32) -> MutatorResult<(u64, usize, usize)> {
        let layout = &self.ext.gdt_layout;
        let desc_size = u64::from(layout.desc_size());
        let block_size = u64::from(layout.block_size());
        let gdt_block = crate::block_group::descriptor_block_for_group(layout, group);
        let byte_offset_in_block = u64::from(group % layout.desc_per_block()) * desc_size;
        let offset = usize::try_from(byte_offset_in_block % block_size).map_err(|_| {
            MutatorError::Ext(ExtError::InvalidGroupDescriptor {
                group,
                reason: "descriptor offset exceeds addressable memory",
            })
        })?;
        Ok((
            gdt_block,
            offset,
            usize::try_from(desc_size).map_err(|_| {
                MutatorError::Ext(ExtError::InvalidGroupDescriptor {
                    group,
                    reason: "descriptor size exceeds addressable memory",
                })
            })?,
        ))
    }

    /// Test shim: returns the count of `BlockBitmap` scratch entries. Used by
    /// truncate tests to assert that at least one block bitmap was dirtied.
    #[cfg(test)]
    pub(crate) fn block_bitmap_scratch_count(&self) -> usize {
        self.blocks
            .values()
            .filter(|s| matches!(s.class, BlockClass::BlockBitmap { .. }))
            .count()
    }

    /// Test shim: exposes `total_clusters_freed` for cascade-free assertions.
    #[cfg(test)]
    pub(crate) fn total_clusters_freed_for_test(&self) -> u64 {
        self.total_clusters_freed
    }

    /// Test shim: returns the in-memory scratch bytes for `block`, or `None`
    /// if no scratch was created for that physical block during the apply
    /// run. Used by EA-inode bigalloc tests to confirm the expected bitmap
    /// bits were actually cleared.
    #[cfg(test)]
    pub(crate) fn block_scratch_bytes_for_test(&self, block: u64) -> Option<&[u8]> {
        self.blocks.get(&block).map(|s| s.content.as_ref())
    }

    /// Test shim: exposes `inode_table_slot` for verifying the expected block number.
    #[cfg(test)]
    pub(crate) fn inode_table_slot_for_test(
        ext: &Ext,
        inum: u32,
    ) -> MutatorResult<(u64, usize, usize)> {
        if inum == 0 || inum > ext.inodes_count {
            return Err(MutatorError::Ext(ExtError::InodeOutOfRange { inode: inum }));
        }
        let group = (inum - 1) / ext.inodes_per_group;
        let index_in_group = u64::from((inum - 1) % ext.inodes_per_group);
        let inode_size = u64::from(ext.inode_size());
        let byte_in_table = index_in_group * inode_size;
        let block_size = u64::from(ext.block_size());
        let table_block = ext.group_descs[group as usize].inode_table;
        let block = table_block + byte_in_table / block_size;
        let offset_in_block = usize::try_from(byte_in_table % block_size)
            .expect("the test fixture value fits in usize");
        Ok((
            block,
            offset_in_block,
            usize::try_from(inode_size).expect("the test fixture value fits in usize"),
        ))
    }
}
