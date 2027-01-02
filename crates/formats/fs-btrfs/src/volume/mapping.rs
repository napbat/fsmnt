//! Logical-to-physical reads across Btrfs chunk profiles.

use fsmnt_parser_core::io::ReadAt;

use super::Btrfs;
use crate::chunk::{MappedSegment, PhysicalLocation, Raid56Segment};
use crate::{BtrfsError, Result, raid56};

#[derive(Clone, Copy)]
enum MappingPurpose {
    Metadata { apply_remap: bool },
    Data,
}

impl<R: ReadAt> Btrfs<R> {
    pub(crate) fn logical_replica_count(&self, logical: u64, apply_remap: bool) -> Result<usize> {
        let segment = self.map_segment(logical, 1, MappingPurpose::Metadata { apply_remap })?;
        replica_count(&segment, logical)
    }

    pub(crate) fn data_replica_count(&self, logical: u64) -> Result<usize> {
        let segment = self.map_segment(logical, 1, MappingPurpose::Data)?;
        replica_count(&segment, logical)
    }

    pub(crate) fn read_logical_exact_from_replica(
        &self,
        logical: u64,
        output: &mut [u8],
        preferred_replica: usize,
        apply_remap: bool,
    ) -> Result<()> {
        self.read_exact_from_replica(
            logical,
            output,
            preferred_replica,
            MappingPurpose::Metadata { apply_remap },
        )
    }

    pub(crate) fn read_data_logical_exact_from_replica(
        &self,
        logical: u64,
        output: &mut [u8],
        preferred_replica: usize,
    ) -> Result<()> {
        self.read_exact_from_replica(logical, output, preferred_replica, MappingPurpose::Data)
    }

    fn read_exact_from_replica(
        &self,
        mut logical: u64,
        mut output: &mut [u8],
        preferred_replica: usize,
        purpose: MappingPurpose,
    ) -> Result<()> {
        while !output.is_empty() {
            let segment = self.map_segment(logical, output.len(), purpose)?;
            if segment.length == 0 {
                return Err(BtrfsError::LogicalAddressUnmapped { logical });
            }
            let target = &mut output[..segment.length];
            self.read_mapped_segment(&segment, target, preferred_replica, logical)?;
            let consumed =
                u64::try_from(segment.length).map_err(|_| BtrfsError::IntegerOverflow)?;
            logical = logical
                .checked_add(consumed)
                .ok_or(BtrfsError::IntegerOverflow)?;
            output = &mut output[segment.length..];
        }
        Ok(())
    }

    #[inline(never)]
    fn map_segment(
        &self,
        logical: u64,
        requested: usize,
        purpose: MappingPurpose,
    ) -> Result<MappedSegment> {
        let source = self
            .state
            .chunks
            .iter()
            .find(|chunk| chunk.contains(logical))
            .ok_or(BtrfsError::LogicalAddressUnmapped { logical })?;
        let source_end = source
            .logical
            .checked_add(source.length)
            .ok_or(BtrfsError::IntegerOverflow)?;
        let source_remaining = source_end
            .checked_sub(logical)
            .ok_or(BtrfsError::IntegerOverflow)?;
        let requested_u64 = u64::try_from(requested).map_err(|_| BtrfsError::IntegerOverflow)?;
        let mut maximum = usize::try_from(source_remaining.min(requested_u64))
            .map_err(|_| BtrfsError::IntegerOverflow)?;
        let apply_remap = match purpose {
            MappingPurpose::Metadata { apply_remap } => apply_remap,
            MappingPurpose::Data => true,
        };
        let source_is_remapped = source.is_remapped();
        let mut mapped_logical = logical;
        if apply_remap && source_is_remapped {
            let translation = self.translate_remap(logical, maximum)?;
            mapped_logical = translation.logical;
            maximum = translation.length;
        }
        let target = self
            .state
            .chunks
            .iter()
            .find(|chunk| chunk.contains(mapped_logical))
            .ok_or(BtrfsError::LogicalAddressUnmapped {
                logical: mapped_logical,
            })?;
        if matches!(purpose, MappingPurpose::Data)
            && self.superblock().has_raid_stripe_tree()
            && target.uses_raid_stripe_tree()
        {
            self.map_raid_stripe(target, mapped_logical, maximum)
        } else {
            target.map(mapped_logical, maximum)
        }
    }

    #[inline(never)]
    fn read_mapped_segment(
        &self,
        segment: &MappedSegment,
        output: &mut [u8],
        preferred_replica: usize,
        logical: u64,
    ) -> Result<()> {
        if let Some(recovery) = &segment.raid56 {
            return self.read_raid56_segment(segment, recovery, output, preferred_replica);
        }

        let location_count = segment.locations.len();
        if location_count == 0 {
            return Err(BtrfsError::LogicalAddressUnmapped { logical });
        }
        let mut last_error = None;
        for relative_index in 0..location_count {
            let location_index = preferred_replica
                .checked_add(relative_index)
                .ok_or(BtrfsError::IntegerOverflow)?
                % location_count;
            let location = segment.locations[location_index];
            match self.read_physical_exact(location, output) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(BtrfsError::LogicalAddressUnmapped { logical }))
    }

    #[inline(never)]
    fn read_raid56_segment(
        &self,
        segment: &MappedSegment,
        recovery: &Raid56Segment,
        output: &mut [u8],
        preferred_replica: usize,
    ) -> Result<()> {
        if preferred_replica == 0
            && let Some(location) = segment.locations.first()
            && self.read_physical_exact(*location, output).is_ok()
        {
            return Ok(());
        }
        raid56::reconstruct_data(
            recovery.data_stripes,
            recovery.parity_stripes,
            recovery.target_data,
            recovery.forced_missing(preferred_replica),
            output,
            |index, stripe_output| {
                let location =
                    recovery
                        .stripes
                        .get(index)
                        .ok_or(BtrfsError::Raid56RecoveryFailed {
                            failures: recovery.parity_stripes.saturating_add(1),
                            parity_stripes: recovery.parity_stripes,
                        })?;
                self.read_physical_exact(*location, stripe_output)
            },
        )
    }

    fn read_physical_exact(&self, location: PhysicalLocation, output: &mut [u8]) -> Result<()> {
        let device = self
            .device(location.device_id, &location.device_uuid)
            .ok_or(BtrfsError::MissingDevice {
                device_id: location.device_id,
            })?;
        device.reader.read_exact_at(location.offset, output)?;
        Ok(())
    }
}

fn replica_count(segment: &MappedSegment, logical: u64) -> Result<usize> {
    let count = match &segment.raid56 {
        Some(recovery) => recovery.replica_count(),
        None => segment.locations.len(),
    };
    if count == 0 {
        return Err(BtrfsError::LogicalAddressUnmapped { logical });
    }
    Ok(count)
}
