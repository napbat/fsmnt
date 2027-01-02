//! The case folding of names, as Linux does it for ext4 and F2FS.

use unicode_normalization::UnicodeNormalization;

/// Returns the folded form of `name`: the canonical decomposition, and then the full
/// case folding of each character. Names that Linux treats as equal have the same
/// form.
pub fn folded(name: &str) -> impl Iterator<Item = char> + '_ {
    name.nfd().flat_map(case_fold)
}

/// Returns the full case folding of `character`, without the Turkish rules.
///
/// For almost each character, this is the lowercase form of its uppercase form. The
/// exceptions are the dotless `ı`, which stays, the capital `ẞ`, whose uppercase
/// form is not `SS`, and the Cherokee letters, which fold to uppercase.
pub fn case_fold(character: char) -> impl Iterator<Item = char> {
    let stays = character == 'ı';
    let to_uppercase = matches!(character, '\u{13A0}'..='\u{13FD}' | '\u{AB70}'..='\u{ABBF}');
    let source = if character == 'ẞ' { 'ß' } else { character };
    source.to_uppercase().flat_map(move |upper| {
        let single = if stays {
            Some(character)
        } else {
            to_uppercase.then_some(upper)
        };
        let lower = single.is_none().then(|| upper.to_lowercase());
        single.into_iter().chain(lower.into_iter().flatten())
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use unicode_casefold::UnicodeCaseFold;

    use super::*;

    #[test]
    fn case_fold_matches_the_reference_crate() {
        for character in '\0'..=char::MAX {
            let reference: Vec<char> = character.case_fold().collect();
            // The reference has the tables of Unicode 9. A later version adds
            // folds, but does not change a fold.
            if reference != [character] || matches!(character, 'ı' | '\u{13A0}'..='\u{13F5}') {
                assert!(case_fold(character).eq(reference), "{character:?}");
            }
        }
    }
}
