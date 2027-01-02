//! The name of a new entry.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push};
use zerocopy::{FromZeros, IntoBytes};

use crate::dir_entry::{
    DIR_ENTRY_SIZE, DirFileEntryData, FatAttributes, LFN_LAST_ENTRY, LFN_PART_LEN, LfnEntryData,
    NT_LOWER_BASE, NT_LOWER_EXTENSION, SFN_SIZE, sfn_checksum,
};
use crate::error::{FatError, Result};

/// The largest number of UTF-16 code units of a name.
const MAX_UNITS: usize = 255;

/// The length of the base of a short name. The extension follows it.
const BASE: usize = 8;

/// A valid name, and the short name to derive from it.
#[derive(Debug)]
pub(super) struct NewName {
    /// The long name in UTF-16, or `None` if the short name tells all.
    long: Option<Vec<u16>>,
    /// The flags that show the letters of the short name in lower case.
    case: u8,
    /// The short name without a number.
    short: [u8; SFN_SIZE],
    /// Whether the short name is the name in upper case.
    exact: bool,
}

impl NewName {
    /// Checks the name and derives the short name.
    pub(super) fn parse(name: &str) -> Result<Self> {
        let forbidden =
            |c: char| c < ' ' || matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|');
        // Windows cuts spaces and periods from the end, so it cannot open such
        // a name. This also refuses `.` and `..`.
        if name.is_empty() || name.ends_with([' ', '.']) || name.contains(forbidden) {
            return Err(FatError::InvalidName);
        }
        let units = name.encode_utf16().count();
        if units > MAX_UNITS {
            return Err(FatError::InvalidName);
        }

        let visible = name.trim_start_matches([' ', '.']);
        let (base, extension) = visible.rsplit_once('.').unwrap_or((visible, ""));
        let mut short = [b' '; SFN_SIZE];
        let (short_base, short_extension) = short.split_at_mut(BASE);
        let base = ShortPart::fill(short_base, base);
        let extension = ShortPart::fill(short_extension, extension);
        let exact = visible.len() == name.len() && base.exact && extension.exact;
        let mixed = base.is_mixed() || extension.is_mixed();
        let mut case = 0;
        if !mixed && base.lower {
            case |= NT_LOWER_BASE;
        }
        if !mixed && extension.lower {
            case |= NT_LOWER_EXTENSION;
        }
        let needs_long = !exact || mixed;
        Ok(Self {
            long: if needs_long {
                Some(try_collect(name.encode_utf16())?)
            } else {
                None
            },
            case: if needs_long { 0 } else { case },
            short,
            exact,
        })
    }

    /// The name of a volume label, which is only a short name.
    pub(super) const fn label(bytes: [u8; SFN_SIZE]) -> Self {
        Self {
            long: None,
            case: 0,
            short: bytes,
            exact: true,
        }
    }

    /// The value of `nt_reserved`.
    pub(super) const fn case(&self) -> u8 {
        self.case
    }

    /// The number of slots that the name and its entry need.
    pub(super) fn slot_count(&self) -> usize {
        1 + self
            .long
            .as_ref()
            .map_or(0, |units| units.len().div_ceil(LFN_PART_LEN))
    }

    /// Returns the slots of the long name in their order on the disk, and then
    /// `entry`, which has the short name `short`.
    pub(super) fn slots(
        &self,
        short: &[u8; SFN_SIZE],
        entry: &DirFileEntryData,
    ) -> Result<Vec<u8>> {
        let units = self.long.as_deref().unwrap_or_default();
        let checksum = sfn_checksum(short);
        let count = units.len().div_ceil(LFN_PART_LEN);
        let mut slots = Vec::new();
        slots
            .try_reserve_exact((count + 1) * DIR_ENTRY_SIZE)
            .map_err(OutOfMemory::from)?;
        let mut flag = LFN_LAST_ENTRY;
        for (index, part) in units.chunks(LFN_PART_LEN).enumerate().rev() {
            // The name ends with 0. The rest of the last part has 0xFFFF.
            let mut bytes = [0xFF; LFN_PART_LEN * 2];
            let padded = part.iter().copied().chain([0]);
            for (stored, unit) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(padded) {
                *stored = unit.to_le_bytes();
            }
            let mut slot = LfnEntryData::new_zeroed();
            slot.sequence = u8::try_from(index + 1).map_err(|_| FatError::InvalidName)? | flag;
            slot.attributes = FatAttributes::LFN.bits();
            slot.checksum = checksum;
            slot.name1.copy_from_slice(&bytes[..10]);
            slot.name2.copy_from_slice(&bytes[10..22]);
            slot.name3.copy_from_slice(&bytes[22..]);
            slots.extend_from_slice(slot.as_bytes());
            flag = 0;
        }
        slots.extend_from_slice(entry.as_bytes());
        Ok(slots)
    }

    /// Returns the short name with `~number` at the end of its base.
    fn numbered(&self, number: u32) -> [u8; SFN_SIZE] {
        let mut digits = [0; BASE - 1];
        let mut rest = number;
        let mut start = digits.len();
        while rest > 0 && start > 0 {
            start -= 1;
            let [digit, ..] = (rest % 10).to_le_bytes();
            digits[start] = b'0' + digit;
            rest /= 10;
        }
        let digits = &digits[start..];
        let keep = self.kept_base(digits.len()).len();
        let mut short = self.short;
        short[keep..BASE].fill(b' ');
        short[keep] = b'~';
        short[keep + 1..=keep + digits.len()].copy_from_slice(digits);
        short
    }

    /// The part of the base before a number of `digits` digits.
    fn kept_base(&self, digits: usize) -> &[u8] {
        let base = trim_end(&self.short[..BASE]);
        &base[..base.len().min(BASE - 1 - digits)]
    }
}

/// How a part of a name fits into a short name.
#[derive(Clone, Copy, Debug)]
struct ShortPart {
    exact: bool,
    lower: bool,
    upper: bool,
}

impl ShortPart {
    /// Fills `short` with the characters of `name` that it can store.
    fn fill(short: &mut [u8], name: &str) -> Self {
        let mut part = Self {
            exact: true,
            lower: false,
            upper: false,
        };
        let mut places = short.iter_mut();
        for c in name.chars() {
            if matches!(c, ' ' | '.') {
                part.exact = false;
                continue;
            }
            let Some(place) = places.next() else {
                part.exact = false;
                break;
            };
            part.lower |= c.is_ascii_lowercase();
            part.upper |= c.is_ascii_uppercase();
            *place = match u8::try_from(c) {
                Ok(byte) if byte.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~".contains(&byte) => {
                    byte.to_ascii_uppercase()
                }
                _ => {
                    part.exact = false;
                    b'_'
                }
            };
        }
        part
    }

    const fn is_mixed(self) -> bool {
        self.lower && self.upper
    }
}

fn trim_end(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    &bytes[..end]
}

/// The short names in a directory that a new name must avoid.
#[derive(Debug)]
pub(super) struct ShortNames<'n> {
    name: &'n NewName,
    /// Whether the short name without a number exists.
    plain: bool,
    /// The numbers that exist.
    numbers: Vec<u32>,
}

impl<'n> ShortNames<'n> {
    pub(super) const fn new(name: &'n NewName) -> Self {
        Self {
            name,
            plain: false,
            numbers: Vec::new(),
        }
    }

    /// Notes the short name of an entry.
    pub(super) fn add(&mut self, short: &[u8; SFN_SIZE]) -> Result<()> {
        self.plain |= *short == self.name.short;
        let (base, extension) = short.split_at(BASE);
        if extension != &self.name.short[BASE..] {
            return Ok(());
        }
        let base = trim_end(base);
        let Some(mark) = base.iter().rposition(|&b| b == b'~') else {
            return Ok(());
        };
        let digits = &base[mark + 1..];
        if digits.is_empty()
            || digits[0] == b'0'
            || !digits.iter().all(u8::is_ascii_digit)
            || base[..mark] != *self.name.kept_base(digits.len())
        {
            return Ok(());
        }
        let number = digits
            .iter()
            .fold(0, |number, digit| number * 10 + u32::from(digit - b'0'));
        Ok(try_push(&mut self.numbers, number)?)
    }

    /// Returns a short name that no entry has.
    pub(super) fn choose(mut self) -> [u8; SFN_SIZE] {
        if self.name.exact && !self.plain {
            return self.name.short;
        }
        self.numbers.sort_unstable();
        let mut free = 1;
        for number in self.numbers {
            if number > free {
                break;
            }
            free = number + 1;
        }
        // A directory has at most 65,536 entries, so the number has five digits.
        self.name.numbered(free)
    }
}
