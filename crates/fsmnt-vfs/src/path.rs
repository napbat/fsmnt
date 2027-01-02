//! The form of a path in a filesystem.

use alloc::borrow::Cow;

/// Normalizes a filesystem path by converting backslashes to forward slashes
/// and stripping a leading drive letter (for example, `C:\foo` becomes
/// `foo`).
///
/// The original path is borrowed when it needs no separator conversion.
/// Removing a drive or root prefix also returns a borrowed subslice; only a
/// remaining backslash requires an owned result.
#[must_use]
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    let relative = relative_path(path);
    if relative.contains('\\') {
        Cow::Owned(relative.replace('\\', "/"))
    } else {
        Cow::Borrowed(relative)
    }
}

/// Removes a leading drive letter and the separators at the start of a path, as
/// [`normalize_path`] does. It does not change the separators, so it needs no
/// memory.
#[must_use]
pub fn relative_path(path: &str) -> &str {
    let without_drive = match path.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => &path[2..],
        _ => path,
    };
    without_drive.trim_start_matches(['/', '\\'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_strips_drive_letter() {
        assert_eq!(normalize_path("C:\\Windows\\System32"), "Windows/System32");
    }

    #[test]
    fn normalize_path_strips_drive_with_forward_slash() {
        assert_eq!(normalize_path("C:/Users/test"), "Users/test");
    }

    #[test]
    fn normalize_path_strips_leading_slash() {
        assert_eq!(normalize_path("/etc/passwd"), "etc/passwd");
    }

    #[test]
    fn normalize_path_converts_backslashes() {
        assert_eq!(normalize_path("foo\\bar\\baz"), "foo/bar/baz");
    }

    #[test]
    fn normalize_path_empty_string() {
        assert_eq!(normalize_path(""), "");
    }

    #[test]
    fn normalize_path_drive_letter_only() {
        assert_eq!(normalize_path("C:\\"), "");
    }

    #[test]
    fn normalize_path_lowercase_drive() {
        assert_eq!(normalize_path("d:\\data\\file.txt"), "data/file.txt");
    }

    #[test]
    fn normalize_path_no_prefix() {
        assert_eq!(normalize_path("relative/path"), "relative/path");
    }

    #[test]
    fn normalize_path_borrows_when_no_separator_conversion_is_needed() {
        assert!(matches!(
            normalize_path("C:/Users/test"),
            Cow::Borrowed("Users/test")
        ));
        assert!(matches!(
            normalize_path("relative/path"),
            Cow::Borrowed("relative/path")
        ));
    }

    #[test]
    fn normalize_path_owns_only_when_converting_separators() {
        assert!(matches!(
            normalize_path("foo\\bar"),
            Cow::Owned(ref normalized) if normalized == "foo/bar"
        ));
    }
}
