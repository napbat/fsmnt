//! The parts of an input.

use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};

use crate::Sector;
use crate::disk::{Disk, SECTOR};

/// The rest of an input. After its end, all values are zero.
#[derive(Clone, Copy, Debug, Default)]
pub struct Script<'d>(&'d [u8]);

impl<'d> Script<'d> {
    /// Starts at the first byte.
    #[must_use]
    pub const fn new(data: &'d [u8]) -> Self {
        Self(data)
    }

    /// Returns whether nothing is left.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut value = [0; N];
        let count = N.min(self.0.len());
        let (here, rest) = self.0.split_at(count);
        value[..count].copy_from_slice(here);
        self.0 = rest;
        value
    }

    /// Takes one byte.
    pub fn byte(&mut self) -> u8 {
        u8::from_le_bytes(self.array())
    }

    /// Takes two bytes.
    pub fn short(&mut self) -> u16 {
        u16::from_le_bytes(self.array())
    }

    /// Takes eight bytes.
    pub fn long(&mut self) -> u64 {
        u64::from_le_bytes(self.array())
    }
}

/// One change of a sector that the operation reads.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Damage {
    sector: u16,
    place: u16,
    kind: u8,
    value: u64,
}

impl Damage {
    pub(crate) fn take(script: &mut Script<'_>) -> Self {
        Self {
            sector: script.short(),
            place: script.short(),
            kind: script.byte(),
            value: script.long(),
        }
    }

    pub(crate) fn apply(self, disks: &[Disk], sectors: &[Sector]) {
        let pick = |number: u64| {
            let count = sectors.len() as u64;
            sectors[usize::try_from(number % count).expect("an index")]
        };
        let (disk, start) = pick(self.sector.into());
        let disk = &disks[disk];
        let mut bytes = [0; SECTOR];
        // Earlier damage can have made a disk shorter.
        if disk.read_exact_at(start, &mut bytes).is_err() {
            return;
        }
        let little = self.value.to_le_bytes();
        let big = self.value.to_be_bytes();
        // A number in the metadata starts at a multiple of its length, or two bytes later.
        let place = usize::from(self.place) % SECTOR;
        let at = |length: usize| place / 2 * 2 % (SECTOR - length + 1);
        match self.kind % 12 {
            0 => bytes[place] = little[0],
            1 => bytes[at(2)..][..2].copy_from_slice(&little[..2]),
            2 => bytes[at(4)..][..4].copy_from_slice(&little[..4]),
            3 => bytes[at(8)..][..8].copy_from_slice(&little),
            4 => bytes[at(2)..][..2].copy_from_slice(&big[6..]),
            5 => bytes[at(4)..][..4].copy_from_slice(&big[4..]),
            6 => bytes[at(8)..][..8].copy_from_slice(&big),
            7 => bytes[place] ^= 1 << (little[0] % 8),
            8 => bytes[place] = bytes[place].wrapping_add(little[0]),
            9 => {
                let (other, start) = pick(self.value);
                if disks[other].read_exact_at(start, &mut bytes).is_err() {
                    return;
                }
            }
            10 => bytes[place..].fill(little[0]),
            // The disk ends here.
            _ => return disk.truncate(start + u64::from(self.place) % SECTOR as u64),
        }
        disk.write_all_at(start, &bytes).expect("a disk in memory");
    }
}
