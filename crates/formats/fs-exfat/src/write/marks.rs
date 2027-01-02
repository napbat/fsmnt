//! The marks of a volume in use: the dirty flag and the share in use.

use super::bitmap::Bitmap;
use super::{read_at, write_at};
use crate::boot_sector::VolumeFlags;
use crate::error::Result;
use crate::exfat::ExFat;
use crate::io::{Read, Seek, Write};

/// Offset of `VolumeFlags` in the boot sector. The checksum does not cover it.
const FLAGS: u64 = 106;

/// Offset of `PercentInUse` in the boot sector, which the checksum skips too.
const PERCENT: u64 = 112;

#[derive(Debug)]
pub(super) struct Marks {
    was_dirty: bool,
    /// Whether this writer set the dirty flag.
    set: bool,
    /// Whether a checker must look at the volume.
    keep: bool,
}

impl Marks {
    pub(super) fn new(exfat: &ExFat) -> Self {
        let was_dirty = exfat.volume_flags().contains(VolumeFlags::VOLUME_DIRTY);
        Self {
            was_dirty,
            set: false,
            keep: was_dirty,
        }
    }

    pub(super) const fn was_dirty(&self) -> bool {
        self.was_dirty
    }

    /// Leaves the volume dirty at the end.
    pub(super) const fn keep_dirty(&mut self) {
        self.keep = true;
    }

    /// Marks the volume as dirty before its first change.
    pub(super) fn set<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if !self.set {
            write_flags(fs, true)?;
            fs.flush()?;
            self.set = true;
        }
        Ok(())
    }

    /// Marks the volume as clean after its last change. No change may wait.
    pub(super) fn clear<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if self.set && !self.keep {
            write_flags(fs, false)?;
            self.set = false;
        }
        Ok(())
    }

    /// Writes the share of the clusters in use, after a change.
    pub(super) fn write_percent<T: Write + Seek>(&self, bitmap: &Bitmap, fs: &mut T) -> Result<()> {
        if self.set {
            write_at(fs, PERCENT, &[bitmap.percent_in_use()])?;
        }
        Ok(())
    }
}

fn write_flags<T: Read + Write + Seek>(fs: &mut T, dirty: bool) -> Result<()> {
    let mut bytes = [0; 2];
    read_at(fs, FLAGS, &mut bytes)?;
    // The other bits are reserved and keep their values.
    let mut flags = VolumeFlags::from_bits_retain(u16::from_le_bytes(bytes));
    flags.set(VolumeFlags::VOLUME_DIRTY, dirty);
    // The specification wants this before the first change.
    flags.remove(VolumeFlags::CLEAR_TO_ZERO);
    write_at(fs, FLAGS, &flags.bits().to_le_bytes())
}
