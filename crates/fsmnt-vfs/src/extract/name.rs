//! Names that the host accepts.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Changes a name so that it is one plain file name of the host.
///
/// The result never has a path separator and is never `.` or `..`. A character
/// that the host cannot have becomes `%` and its number in hexadecimal.
pub(super) fn host_name(name: &str, is_windows: bool) -> Cow<'_, str> {
    if name.is_empty() {
        return Cow::Borrowed("%00");
    }
    let last = name.chars().count() - 1;
    let is_bad = |index: usize, character: char| match character {
        '/' | '\0' => true,
        // `.` and `..`, and on Windows each name that ends with a dot.
        '.' => (is_windows && index == last) || name == "." || name == "..",
        // Windows removes a space at the end.
        ' ' => is_windows && index == last,
        '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\u{1}'..='\u{1f}' => is_windows,
        _ => is_windows && index == 0 && is_device(name),
    };
    if !name
        .char_indices()
        .enumerate()
        .any(|(index, (_, character))| is_bad(index, character))
    {
        return Cow::Borrowed(name);
    }
    let mut result = String::with_capacity(name.len() + 4);
    for (index, character) in name.chars().enumerate() {
        if is_bad(index, character) {
            write!(result, "%{:02X}", u32::from(character)).expect("a string takes each character");
        } else {
            result.push(character);
        }
    }
    Cow::Owned(result)
}

/// Returns whether Windows opens a device for this name. An extension does not
/// change that.
fn is_device(name: &str) -> bool {
    let base = name.split(['.', ' ']).next().unwrap_or(name);
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| base.eq_ignore_ascii_case(device))
    {
        return true;
    }
    let mut characters = base.chars();
    let number = characters.next_back();
    let port = characters.as_str();
    (port.eq_ignore_ascii_case("COM") || port.eq_ignore_ascii_case("LPT"))
        && number.is_some_and(|number| matches!(number, '0'..='9' | '¹' | '²' | '³'))
}

#[cfg(test)]
mod tests {
    use super::host_name;

    #[test]
    fn a_name_is_one_plain_name_of_the_host() {
        for (name, windows, unix) in [
            ("plain.txt", "plain.txt", "plain.txt"),
            ("café 1.txt", "café 1.txt", "café 1.txt"),
            ("", "%00", "%00"),
            (".", "%2E", "%2E"),
            ("..", "%2E%2E", "%2E%2E"),
            ("...", "..%2E", "..."),
            ("../up", "..%2Fup", "..%2Fup"),
            ("a\\b", "a%5Cb", "a\\b"),
            ("C:", "C%3A", "C:"),
            ("file:stream", "file%3Astream", "file:stream"),
            ("dot.", "dot%2E", "dot."),
            ("space ", "space%20", "space "),
            ("nul", "%6Eul", "nul"),
            ("COM1.txt", "%43OM1.txt", "COM1.txt"),
            ("LPT²", "%4CPT²", "LPT²"),
            ("console", "console", "console"),
            ("COMB", "COMB", "COMB"),
            ("a\0b\n", "a%00b%0A", "a%00b\n"),
        ] {
            assert_eq!(host_name(name, true), windows, "{name:?} on Windows");
            assert_eq!(host_name(name, false), unix, "{name:?} on Unix");
        }
    }
}
