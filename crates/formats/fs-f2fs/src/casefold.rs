//! Names in directories that do not distinguish upper and lower case.

use alloc::vec::Vec;

#[cfg(feature = "unicode-casefold")]
use fsmnt_parser_core::casefold::folded;
use fsmnt_parser_core::memory::{OutOfMemory, try_to_vec};

/// A name to compare with other names.
pub(crate) struct Query<'n> {
    name: &'n [u8],
    /// `None` if the directory distinguishes case, or if the name has no folded form.
    folded: Option<Vec<u8>>,
    is_casefolded: bool,
}

impl<'n> Query<'n> {
    /// Makes a query for a directory.
    pub(crate) fn new(name: &'n [u8], is_casefolded: bool) -> Result<Self, OutOfMemory> {
        Ok(Self {
            name,
            folded: if is_casefolded { fold(name)? } else { None },
            is_casefolded,
        })
    }

    /// Returns the bytes that the hash of the name covers, or `None` if this build
    /// does not know them.
    pub(crate) fn hashed(&self) -> Option<&[u8]> {
        match &self.folded {
            Some(folded) => Some(folded),
            // Linux uses a name that is not UTF-8 as it is.
            None if !self.is_casefolded || core::str::from_utf8(self.name).is_err() => {
                Some(self.name)
            }
            None => None,
        }
    }

    pub(crate) fn matches(&self, candidate: &[u8]) -> bool {
        if candidate == self.name {
            return true;
        }
        let Some(folded) = &self.folded else {
            return self.is_casefolded && candidate.eq_ignore_ascii_case(self.name);
        };
        if candidate.is_ascii() {
            // The folded form of an ASCII name is its lowercase form.
            return candidate.eq_ignore_ascii_case(folded);
        }
        matches_folded(candidate, folded)
    }
}

/// Returns the form that is the same for all names that are equal, or `None` for a
/// name that is not UTF-8 or that this build cannot fold.
fn fold(name: &[u8]) -> Result<Option<Vec<u8>>, OutOfMemory> {
    if name.is_ascii() {
        let mut folded = try_to_vec(name)?;
        folded.make_ascii_lowercase();
        return Ok(Some(folded));
    }
    #[cfg(feature = "unicode-casefold")]
    if let Ok(name) = core::str::from_utf8(name) {
        let folded = fsmnt_parser_core::memory::try_string(folded(name))?;
        return Ok(Some(folded.into_bytes()));
    }
    Ok(None)
}

#[cfg(feature = "unicode-casefold")]
fn matches_folded(candidate: &[u8], query: &[u8]) -> bool {
    match (core::str::from_utf8(candidate), core::str::from_utf8(query)) {
        (Ok(candidate), Ok(query)) => folded(candidate).eq(query.chars()),
        _ => false,
    }
}

#[cfg(not(feature = "unicode-casefold"))]
const fn matches_folded(_: &[u8], _: &[u8]) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_equal(query: &str, candidate: &str) -> bool {
        let query = Query::new(query.as_bytes(), true).expect("memory");
        query.matches(candidate.as_bytes())
    }

    #[test]
    fn only_a_casefolded_directory_ignores_the_case() {
        assert!(is_equal("ReadMe.TXT", "README.txt"));
        assert!(!is_equal("readme", "readme2"));
        let query = Query::new(b"ReadMe", false).expect("memory");
        assert!(!query.matches(b"readme"));
        assert_eq!(query.hashed(), Some(&b"ReadMe"[..]));
    }

    #[cfg(feature = "unicode-casefold")]
    #[test]
    fn other_letters_fold_too() {
        assert!(is_equal("STRASSE", "straße"));
        assert!(is_equal("straße", "STRASSE"));
        assert!(is_equal("Ünïcode", "u\u{308}NI\u{308}CODE"));
        assert!(!is_equal("Σ", "ß"));
    }
}
