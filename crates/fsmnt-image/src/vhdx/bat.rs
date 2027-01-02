//! The entries of the block allocation table.

use super::VhdxError;
use super::format::MIB;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PayloadState {
    NotPresent,
    Undefined,
    Zero,
    Unmapped,
    FullyPresent,
    PartiallyPresent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SectorBitmapState {
    NotPresent,
    Present,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PayloadBlockIndex(pub(super) u64);

impl PayloadBlockIndex {
    pub(super) fn bat_index(self, chunk_ratio: u64) -> Result<u64, VhdxError> {
        self.0
            .checked_add(self.0 / chunk_ratio)
            .ok_or(VhdxError::OutOfBounds)
    }

    pub(super) fn sector_bitmap_bat_index(self, chunk_ratio: u64) -> Result<u64, VhdxError> {
        (self.0 / chunk_ratio)
            .checked_mul(chunk_ratio + 1)
            .and_then(|value| value.checked_add(chunk_ratio))
            .ok_or(VhdxError::OutOfBounds)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct BatEntry {
    pub(super) state: PayloadState,
    pub(super) file_offset: u64,
}

impl BatEntry {
    /// Returns the entry as the file has it.
    pub(super) fn to_raw(self) -> u64 {
        let state = match self.state {
            PayloadState::NotPresent => 0,
            PayloadState::Undefined => 1,
            PayloadState::Zero => 2,
            PayloadState::Unmapped => 3,
            PayloadState::FullyPresent => 6,
            PayloadState::PartiallyPresent => 7,
        };
        (self.file_offset / MIB) << 20 | state
    }

    pub(super) fn parse(raw: u64) -> Result<Self, VhdxError> {
        if raw & 0x000f_fff8 != 0 {
            return Err(VhdxError::Invalid("reserved VHDX BAT bits are set"));
        }
        let state = match raw & 0x7 {
            0 => PayloadState::NotPresent,
            1 => PayloadState::Undefined,
            2 => PayloadState::Zero,
            3 => PayloadState::Unmapped,
            6 => PayloadState::FullyPresent,
            7 => PayloadState::PartiallyPresent,
            _ => return Err(VhdxError::Invalid("reserved VHDX BAT state")),
        };
        let file_offset = (raw >> 20).checked_mul(MIB).ok_or(VhdxError::OutOfBounds)?;
        let is_present = matches!(
            state,
            PayloadState::FullyPresent | PayloadState::PartiallyPresent
        );
        if is_present == (file_offset == 0) {
            return Err(VhdxError::Invalid(
                "VHDX BAT state has an invalid file offset",
            ));
        }
        Ok(Self { state, file_offset })
    }

    pub(super) fn sector_bitmap_state(self) -> Result<SectorBitmapState, VhdxError> {
        match self.state {
            PayloadState::NotPresent => Ok(SectorBitmapState::NotPresent),
            PayloadState::FullyPresent => Ok(SectorBitmapState::Present),
            _ => Err(VhdxError::Invalid("invalid VHDX sector-bitmap BAT state")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typed_payload_states() {
        for (raw, expected) in [
            (0, PayloadState::NotPresent),
            (1, PayloadState::Undefined),
            (2, PayloadState::Zero),
            (3, PayloadState::Unmapped),
            ((4_u64 << 20) | 6, PayloadState::FullyPresent),
            ((4_u64 << 20) | 7, PayloadState::PartiallyPresent),
        ] {
            let entry = BatEntry::parse(raw).unwrap();
            assert_eq!((entry.state, entry.to_raw()), (expected, raw));
        }
        assert!(BatEntry::parse(4).is_err());
        assert!(BatEntry::parse(6).is_err());
        assert!(BatEntry::parse(1_u64 << 20).is_err());
        assert!(BatEntry::parse(8).is_err());
    }

    #[test]
    fn interleaves_sector_bitmap_entries_at_chunk_boundaries() {
        const CHUNK_RATIO: u64 = 4096;
        assert_eq!(PayloadBlockIndex(0).bat_index(CHUNK_RATIO).unwrap(), 0);
        assert_eq!(
            PayloadBlockIndex(CHUNK_RATIO - 1)
                .bat_index(CHUNK_RATIO)
                .unwrap(),
            CHUNK_RATIO - 1
        );
        assert_eq!(
            PayloadBlockIndex(CHUNK_RATIO)
                .bat_index(CHUNK_RATIO)
                .unwrap(),
            CHUNK_RATIO + 1
        );
        assert_eq!(
            PayloadBlockIndex(CHUNK_RATIO)
                .sector_bitmap_bat_index(CHUNK_RATIO)
                .unwrap(),
            2 * CHUNK_RATIO + 1
        );
    }
}
