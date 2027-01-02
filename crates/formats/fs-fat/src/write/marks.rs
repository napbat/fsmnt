//! The marks of a volume in use: the dirty bits and the `FSInfo` structure.

use fsmnt_parser_core::boot_sector::{BOOT_SECTOR_SIZE, Fat32FsInfo};
use fsmnt_parser_core::io::Staged;
use zerocopy::FromBytes;

use super::table::Table;
use super::{read_at, write_at};
use crate::error::Result;
use crate::fat::{Fat, FatType};
use crate::io::{Read, Seek, Write};

/// Offset of the free cluster count in `FSInfo`. The search start follows it.
const INFO_COUNTS: u64 = 488;

/// Bit of the state byte: the volume is in use.
const STATE_DIRTY: u8 = 0x01;

#[derive(Debug)]
pub(super) struct Marks {
    /// The offset of the state byte in the boot sector, if it has one.
    state: Option<u64>,
    /// The bit of the second FAT entry that is set on a clean volume.
    clean_bit: Option<u32>,
    /// The offset of the `FSInfo` structure, if it is valid.
    info: Option<u64>,
    was_dirty: bool,
    /// Whether the dirty bits are set by this writer.
    set: bool,
    /// Whether a checker must look at the volume.
    keep: bool,
}

impl Marks {
    pub(super) fn read<T: Read + Write + Seek>(
        fat: &Fat,
        table: &mut Table,
        fs: &mut Staged<'_, T>,
    ) -> Result<Self> {
        let (state, clean_bit) = match fat.fat_type() {
            FatType::Fat12 => (0x25, None),
            FatType::Fat16 => (0x25, Some(0x8000)),
            FatType::Fat32 => (0x41, Some(0x0800_0000)),
        };
        // The next byte tells whether the boot sector has the state byte. Old
        // volumes have program code there.
        let mut bytes = [0; 2];
        read_at(fs, state, &mut bytes)?;
        let [state_byte, signature] = bytes;
        let state = matches!(signature, 0x28 | 0x29).then_some(state);

        let mut was_dirty = state.is_some() && state_byte & STATE_DIRTY != 0;
        if let Some(bit) = clean_bit {
            was_dirty |= table.entry(fs, 1)? & bit == 0;
        }
        Ok(Self {
            state,
            clean_bit,
            info: read_info(fat, table, fs)?,
            was_dirty,
            set: false,
            keep: was_dirty,
        })
    }

    pub(super) const fn was_dirty(&self) -> bool {
        self.was_dirty
    }

    /// Leaves the volume dirty at the end.
    pub(super) const fn keep_dirty(&mut self) {
        self.keep = true;
    }

    /// Marks the volume as dirty before its first change.
    pub(super) fn set<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut Staged<'_, T>,
    ) -> Result<()> {
        if !self.set {
            self.write(table, fs, true)?;
            fs.flush()?;
            self.set = true;
        }
        Ok(())
    }

    /// Marks the volume as clean after its last change. No change may wait.
    pub(super) fn clear<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut Staged<'_, T>,
    ) -> Result<()> {
        if self.set && !self.keep {
            self.write(table, fs, false)?;
            self.set = false;
        }
        Ok(())
    }

    fn write<T: Read + Write + Seek>(
        &self,
        table: &mut Table,
        fs: &mut Staged<'_, T>,
        dirty: bool,
    ) -> Result<()> {
        if let Some(bit) = self.clean_bit {
            let value = table.entry(fs, 1)?;
            let value = if dirty { value & !bit } else { value | bit };
            table.write_entry(fs, 1, value)?;
        }
        if let Some(offset) = self.state {
            let mut state = [0];
            read_at(fs, offset, &mut state)?;
            if dirty {
                state[0] |= STATE_DIRTY;
            } else {
                state[0] &= !STATE_DIRTY;
            }
            write_at(fs, offset, &state)?;
        }
        Ok(())
    }

    /// Writes the free cluster count and the search start, after a change.
    pub(super) fn write_info<T: Read + Write + Seek>(
        &self,
        table: &Table,
        fs: &mut Staged<'_, T>,
    ) -> Result<()> {
        if let Some(info) = self.info.filter(|_| self.set) {
            let mut counts = [0; 8];
            counts[..4].copy_from_slice(&table.free_count().to_le_bytes());
            counts[4..].copy_from_slice(&table.next_search().to_le_bytes());
            write_at(fs, info + INFO_COUNTS, &counts)?;
        }
        Ok(())
    }
}

/// Finds the `FSInfo` structure, and takes the search start from it.
fn read_info<T: Read + Seek>(fat: &Fat, table: &mut Table, fs: &mut T) -> Result<Option<u64>> {
    let Some(sector) = fat
        .fs_info_sector()
        .filter(|&sector| u32::from(sector) < fat.fat_start_sector())
    else {
        return Ok(None);
    };
    let offset = u64::from(sector) * u64::from(fat.sector_size());
    let mut bytes = [0; BOOT_SECTOR_SIZE];
    read_at(fs, offset, &mut bytes)?;
    Ok(match Fat32FsInfo::read_from_bytes(&bytes) {
        Ok(info) if info.is_valid() => {
            table.search_from(info.next_free_cluster.get());
            Some(offset)
        }
        _ => None,
    })
}
