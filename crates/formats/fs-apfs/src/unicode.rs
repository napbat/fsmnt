//! APFS directory-name hashing and Unicode-aware name folding.
//!
//! A directory-entry key on a case-insensitive or normalization-insensitive
//! volume (`j_drec_hashed_key_t`) carries a precomputed hash of the name.
//! The hash is a CRC-32C over the name after Unicode normalization (NFD)
//! and, on case-insensitive volumes, case folding — letting a lookup find
//! an entry without normalizing every name in the directory.
//!
//! Normalization (NFD) is exact: Unicode's Normalization Stability Policy
//! freezes every canonical decomposition, so the `unicode-normalization`
//! crate matches Apple's Unicode-10 tables for all assigned code points.
//! Case folding is the full one of Unicode 9, in which `ß` is `ss`. The hashes of the
//! kernel module `linux-apfs-rw` for 2,610 letters agree. It keeps the letters that got a
//! case later, and so does this module.
//!
//! apfs-fuse `ApfsLib/Util.cpp` (`HashFilename`), `ApfsLib/Crc32.cpp`.

use alloc::vec::Vec;

use fsmnt_parser_core::casefold::case_fold;
use fsmnt_parser_core::crc32c_update;
use fsmnt_parser_core::memory::{OutOfMemory, try_collect};
use unicode_normalization::char::{canonical_combining_class, decompose_canonical};

use crate::directory::{J_DREC_HASH_SHIFT, J_DREC_LEN_MASK};

/// A combining mark: its class, its place in the decomposition, and the mark.
type Mark = (u8, usize, char);

/// The canonical decomposition (NFD) of a text.
///
/// It needs no memory. NFD sorts each run of combining marks by their class, and
/// a run has no limit but the length of the name. So the iterator searches the
/// run again for each mark.
struct Decomposed<'a> {
    /// The text, without the characters that are complete.
    text: &'a str,
    /// The number of finished characters of the decomposition of `text`.
    finished: usize,
    /// The class and the place of the last mark of the current run.
    last: Option<(u8, usize)>,
}

impl<'a> Decomposed<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            text,
            finished: 0,
            last: None,
        }
    }

    /// Finds the next mark of the current run, and the starter that ends it. Both
    /// have their place in the decomposition.
    fn find_next(&self) -> (Option<Mark>, Option<(usize, char)>) {
        let mut next: Option<Mark> = None;
        let mut starter = None;
        let mut place = 0;
        for character in self.text.chars() {
            decompose_canonical(character, |part| {
                if place >= self.finished && starter.is_none() {
                    let class = canonical_combining_class(part);
                    if class == 0 {
                        starter = Some((place, part));
                    } else if self.last.is_none_or(|last| (class, place) > last)
                        && next.is_none_or(|(least, ..)| class < least)
                    {
                        next = Some((class, place, part));
                    }
                }
                place += 1;
            });
            if starter.is_some() {
                break;
            }
        }
        (next, starter)
    }

    /// Ends the run with the starter at `place`.
    fn finish_run(&mut self, place: usize) {
        self.last = None;
        self.finished = place + 1;
        while let Some(character) = self.text.chars().next() {
            let mut length = 0;
            decompose_canonical(character, |_| length += 1);
            if length > self.finished {
                break;
            }
            self.finished -= length;
            self.text = &self.text[character.len_utf8()..];
        }
    }
}

impl Iterator for Decomposed<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        let (mark, starter) = self.find_next();
        if let Some((class, place, mark)) = mark {
            self.last = Some((class, place));
            return Some(mark);
        }
        let (place, starter) = starter?;
        self.finish_run(place);
        Some(starter)
    }
}

/// Whether the letter got a case after Unicode 9. APFS cannot know it, unless a later
/// macOS changed the format.
pub(crate) const fn has_new_case(letter: char) -> bool {
    matches!(
        letter,
        '\u{1C89}'..='\u{1CBF}'
            | '\u{2C2F}'
            | '\u{2C5F}'
            | '\u{A7B8}'..='\u{A7FF}'
            | '\u{10570}'..='\u{105BF}'
            | '\u{10D50}'..='\u{10D8F}'
            | '\u{16E40}'..='\u{16E7F}'
            | '\u{16EA0}'..='\u{16EDF}'
    )
}

/// The case folding of one letter, and its length.
// Not inline: the iterators of the standard library are large, and a request has a small
// stack.
#[inline(never)]
fn fold(letter: char) -> ([char; 3], usize) {
    let mut letters = [letter; 3];
    if has_new_case(letter) {
        return (letters, 1);
    }
    let mut length = 0;
    for (place, folded) in letters.iter_mut().zip(case_fold(letter)) {
        *place = folded;
        length += 1;
    }
    (letters, length)
}

/// Streaming normalization and optional case folding.
struct NormalizedChars<'a> {
    letters: Decomposed<'a>,
    folds_case: bool,
    /// The folding of the last letter, and the part of it that comes next.
    folded: [char; 3],
    rest: core::ops::Range<usize>,
}

impl Iterator for NormalizedChars<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        if let Some(index) = self.rest.next() {
            return Some(self.folded[index]);
        }
        let letter = self.letters.next()?;
        if letter.is_ascii() && self.folds_case {
            return Some(letter.to_ascii_lowercase());
        }
        if !self.folds_case {
            return Some(letter);
        }
        let length;
        (self.folded, length) = fold(letter);
        self.rest = 1..length;
        Some(self.folded[0])
    }
}

const fn normalized_chars(name: &str, folds_case: bool) -> NormalizedChars<'_> {
    NormalizedChars {
        letters: Decomposed::new(name),
        folds_case,
        folded: ['\0'; 3],
        rest: 0..0,
    }
}

/// Normalizes `name` to NFD and, when `case_fold` is set, case-folds it,
/// returning the resulting code-point sequence.
///
/// This is the canonical form APFS hashes and compares; the hash and the
/// fallback comparison in [`crate::directory`] both go through it, so they
/// always agree.
///
/// # Errors
///
/// Returns an error without memory for the sequence.
pub fn normalize_fold(name: &str, case_fold: bool) -> Result<Vec<char>, OutOfMemory> {
    try_collect(normalized_chars(name, case_fold))
}

/// Compares two APFS names without materializing their normalized forms.
#[must_use]
pub(crate) fn names_equal(left: &str, right: &str, case_fold: bool) -> bool {
    normalized_chars(left, case_fold).eq(normalized_chars(right, case_fold))
}

/// Computes the `name_len_and_hash` field of a `j_drec_hashed_key_t` for
/// `name`, case-folding when `case_fold` is set.
///
/// The result packs the 22-bit name hash in the high bits and the stored
/// name length — the UTF-8 byte length plus the trailing NUL — in the low
/// ten bits (apfs-fuse `Util.cpp:277`).
#[must_use]
pub fn name_hash(name: &str, case_fold: bool) -> u32 {
    // The CRC-32C runs over the code points as little-endian 32-bit values.
    // APFS uses the raw register value (apfs-fuse `Crc32::GetCRC`), as ext4 does.
    let mut crc = 0xFFFF_FFFF;
    for ch in normalized_chars(name, case_fold) {
        crc = crc32c_update(crc, &u32::from(ch).to_le_bytes());
    }
    let hash = crc & 0x003F_FFFF;
    // The stored name length includes the trailing NUL.
    let masked_len = name.len() & usize::try_from(J_DREC_LEN_MASK).unwrap_or(usize::MAX);
    let name_len = u32::try_from(masked_len)
        .unwrap_or_default()
        .wrapping_add(1)
        & J_DREC_LEN_MASK;
    pack_hash_len(hash, name_len)
}

/// Packs a 22-bit hash into the high bits and a 10-bit length into the low
/// bits of a `j_drec_hashed_key_t::name_len_and_hash` field. The two fields
/// occupy disjoint bit ranges, so `|` and `^` produce the same value here —
/// the `mutants::skip` below acknowledges that equivalence.
#[cfg_attr(test, mutants::skip)]
fn pack_hash_len(hash: u32, name_len: u32) -> u32 {
    (hash << J_DREC_HASH_SHIFT) | name_len
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    #[test]
    fn decomposition_agrees_with_the_unicode_crate() {
        // Each character alone, and between marks of other classes.
        for character in '\0'..=char::MAX {
            let text = alloc::format!("{character}\u{301}\u{316}{character}");
            assert!(Decomposed::new(&text).eq(text.nfd()), "{character:?}");
        }
        // Long runs of marks in each order, at the start and after a starter.
        let marks = [
            '\u{301}',
            '\u{316}',
            '\u{334}',
            '\u{345}',
            '\u{1D165}',
            '\u{344}',
        ];
        for seed in 0..500_usize {
            let text: alloc::string::String = (0..seed % 90)
                .map(|index| match (seed * 31 + index * index * 7) % 8 {
                    other @ 0..6 => marks[other],
                    6 => '\u{1E69}',
                    _ => 'q',
                })
                .collect();
            assert!(Decomposed::new(&text).eq(text.nfd()), "{text:?}");
        }
    }

    #[test]
    fn crc32c_matches_the_standard_check_vector() {
        // The CRC-32C check value of "123456789" is 0xE3069283 once the
        // final XOR is applied; crc32c_update() omits that XOR, as APFS does.
        assert_eq!(
            crc32c_update(0xFFFF_FFFF, b"123456789") ^ 0xFFFF_FFFF,
            0xE306_9283
        );
    }

    #[test]
    fn normalize_fold_lowercases_ascii_when_folding() {
        assert_eq!(
            normalize_fold("ReadMe", true).unwrap(),
            vec!['r', 'e', 'a', 'd', 'm', 'e']
        );
        assert_eq!(
            normalize_fold("ReadMe", false).unwrap(),
            vec!['R', 'e', 'a', 'd', 'M', 'e']
        );
    }

    #[test]
    fn normalize_fold_decomposes_a_precomposed_accent() {
        // U+00E9 (é) decomposes to 'e' + U+0301 (combining acute accent).
        assert_eq!(
            normalize_fold("\u{00E9}", false).unwrap(),
            vec!['e', '\u{0301}']
        );
    }

    #[test]
    fn streaming_comparison_normalizes_and_folds_without_changing_semantics() {
        assert!(names_equal("caf\u{00E9}", "cafe\u{0301}", false));
        assert!(names_equal("ReadMe", "readme", true));
        assert!(!names_equal("ReadMe", "readme", false));
    }

    #[test]
    fn name_hash_packs_the_name_length() {
        // The low ten bits hold the UTF-8 length plus the NUL.
        let packed = name_hash("file.txt", false);
        assert_eq!(
            packed & J_DREC_LEN_MASK,
            u32::try_from("file.txt".len()).expect("the test fixture value fits in u32") + 1
        );
    }

    #[test]
    fn name_hash_folds_case_when_requested() {
        // Case variants collide only under case folding.
        assert_eq!(name_hash("Photos", true), name_hash("photos", true));
        assert_ne!(name_hash("Photos", false), name_hash("photos", false));
    }

    /// Hashes that `linux-apfs-rw` stored for names of one letter after six digits.
    #[test]
    fn name_hash_folds_as_the_kernel_module() {
        for (name, hash) in [
            ("0000df\u{df}", 0x0036_43BB),
            ("001e9e\u{1e9e}", 0x003C_C563),
            ("0003c2\u{03c2}", 0x002F_A428),
            ("000149\u{0149}", 0x0010_3173),
            ("00fb03\u{fb03}", 0x001B_94F8),
            ("00abaa\u{abaa}", 0x0000_2970),
            ("000131\u{0131}", 0x001E_B4F1),
            ("001caf\u{1caf}", 0x003C_0F02),
            ("002c6f\u{2c6f}", 0x0022_DE10),
            ("0003d0\u{03d0}", 0x0020_221F),
        ] {
            assert_eq!(name_hash(name, true) >> J_DREC_HASH_SHIFT, hash, "{name}");
        }
    }

    #[test]
    fn name_hash_matches_known_reference_vectors() {
        // Computed against the unmutated `crc & 0x003F_FFFF` mask, so
        // a mutation that flips `&` to `^` (or otherwise perturbs the low
        // 22 bits) changes these absolute values. Inputs span ASCII and
        // a typical filename so the hashes cover non-trivial bit patterns.
        assert_eq!(name_hash("a", false), 0x7957_B002);
        assert_eq!(name_hash("ReadMe", false), 0x966F_A007);
        assert_eq!(name_hash("file.txt", false), 0x03C1_7C09);
    }

    #[test]
    fn name_hash_matches_an_nfc_and_nfd_spelling() {
        // Precomposed "café" and decomposed "cafe\u{0301}" normalize alike,
        // so their hash bits agree even though the stored byte lengths —
        // and thus the packed length bits — differ.
        assert_eq!(
            name_hash("caf\u{00E9}", false) >> J_DREC_HASH_SHIFT,
            name_hash("cafe\u{0301}", false) >> J_DREC_HASH_SHIFT,
        );
    }
}
