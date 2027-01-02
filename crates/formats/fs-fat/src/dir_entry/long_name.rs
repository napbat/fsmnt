//! The assembly of a long name from its slots.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::OutOfMemory;

use super::{
    LFN_LAST_ENTRY, LFN_MAX_ENTRIES, LFN_MAX_LEN, LFN_PART_LEN, LFN_SEQ_MASK, LfnEntryData,
    SFN_SIZE, sfn_checksum,
};
use crate::error::Result;

/// Collects the slots of a long name, which are before the short entry.
#[derive(Clone, Debug, Default)]
pub(crate) struct LongNameCollector {
    /// UTF-16 code units. The heap holds them, because a name has up to 520 bytes.
    units: Vec<u16>,
    /// The checksum of the short name that the slots state.
    checksum: u8,
    active: bool,
}

impl LongNameCollector {
    /// Forgets the slots, because another slot interrupted them.
    pub(crate) fn reset(&mut self) {
        self.active = false;
        self.units.clear();
    }

    /// Adds a slot, and returns whether it is a part of a name.
    pub(crate) fn push(&mut self, slot: &LfnEntryData) -> Result<bool> {
        let number = usize::from(slot.sequence & LFN_SEQ_MASK);
        if number == 0 || number > LFN_MAX_ENTRIES {
            self.reset();
            return Ok(false);
        }
        // The last part of the name comes first.
        if slot.sequence & LFN_LAST_ENTRY != 0 {
            self.active = true;
            self.checksum = slot.checksum;
            self.units.clear();
        }
        if self.active && slot.checksum == self.checksum {
            let mut part = [0; LFN_PART_LEN];
            let length = slot.extract_chars(&mut part);
            let start = (number - 1) * LFN_PART_LEN;
            let end = (start + length).min(LFN_MAX_LEN);
            if let Some(missing) = end.checked_sub(self.units.len()) {
                self.units.try_reserve(missing).map_err(OutOfMemory::from)?;
                self.units.resize(end, 0);
            }
            self.units[start..end].copy_from_slice(&part[..end - start]);
        }
        Ok(self.active)
    }

    /// Returns the name of the entry with the short name `short`, or an empty
    /// slice if the slots do not belong to it.
    pub(crate) fn finish(&mut self, short: &[u8; SFN_SIZE]) -> &[u16] {
        if !self.active || self.checksum != sfn_checksum(short) {
            self.units.clear();
        }
        self.active = false;
        &self.units
    }

    /// Returns the result of the last [`finish`](Self::finish) again.
    pub(crate) fn name(&self) -> &[u16] {
        &self.units
    }
}
