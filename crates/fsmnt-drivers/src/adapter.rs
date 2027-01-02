//! Mechanics shared by the format-specific adapters.

mod cache;
mod read;
mod read_ahead;

pub(crate) use cache::{CachedTarget, PathCache, TargetCache};
pub(crate) use read::{
    read_all_through, read_at_through, read_available, read_link_target, read_up_to,
};
pub(crate) use read_ahead::{with_planned_reads, with_read_ahead};

use fsmnt_vfs::{FsError, FsResult};

/// Convert a lookup result into the `TargetFilesystem::try_exists` contract.
pub(crate) fn found<T>(result: FsResult<T>) -> FsResult<bool> {
    found_and(result, |_| true)
}

/// Convert a successful lookup with a predicate into a `try_is_*` result.
pub(crate) fn found_and<T>(
    result: FsResult<T>,
    predicate: impl FnOnce(T) -> bool,
) -> FsResult<bool> {
    match result {
        Ok(value) => Ok(predicate(value)),
        Err(FsError::NotFound(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Split a POSIX path into byte-exact components, resolving `.` and `..`
/// lexically.
///
/// Unlike [`fsmnt_vfs::normalize_path`], every non-`/` byte is preserved
/// verbatim: ext and Btrfs permit `\` and `:` in filenames, so rewriting them
/// would make those entries unopenable.
pub(crate) fn posix_components(path: &str) -> Vec<&str> {
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            name => components.push(name),
        }
    }
    components
}

/// Decode owned UTF-8 bytes without reallocating the common valid case.
///
/// Filesystems that permit arbitrary or damaged names still receive lossy
/// replacement characters, while conforming UTF-8 names transfer their
/// existing allocation directly into the returned string.
pub(crate) fn string_from_bytes(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|invalid| String::from_utf8_lossy(invalid.as_bytes()).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn found_distinguishes_absence_from_other_errors() {
        assert!(found(Ok(())).expect("successful lookup"));
        assert!(!found::<()>(Err(FsError::NotFound("/missing".to_string()))).expect("not found"));
        assert!(matches!(
            found::<()>(Err(FsError::NotAFile("/directory".to_string()))),
            Err(FsError::NotAFile(_))
        ));
    }

    #[test]
    fn found_and_applies_the_predicate_only_to_present_values() {
        assert!(found_and(Ok(2_u8), |value| value.is_multiple_of(2)).expect("present value"));
        assert!(
            !found_and::<u8>(
                Err(FsError::NotFound("/missing".to_string())),
                |_| unreachable!("missing values do not reach the predicate"),
            )
            .expect("not found")
        );
    }

    #[test]
    fn posix_components_handle_root_and_empty_paths() {
        assert_eq!(posix_components(""), [] as [&str; 0]);
        assert_eq!(posix_components("/"), [] as [&str; 0]);
    }

    #[test]
    fn posix_components_collapse_separators() {
        assert_eq!(posix_components("/foo/bar"), ["foo", "bar"]);
        assert_eq!(posix_components("foo/bar"), ["foo", "bar"]);
        assert_eq!(posix_components("//foo///bar//"), ["foo", "bar"]);
    }

    #[test]
    fn posix_components_preserve_backslash_and_colon() {
        // Both are legal filename bytes on ext and Btrfs; the
        // Windows-oriented normalisation must not be applied here.
        assert_eq!(posix_components("/a\\b"), ["a\\b"]);
        assert_eq!(posix_components("/C:literal"), ["C:literal"]);
        assert_eq!(posix_components("/foo/a:b:c"), ["foo", "a:b:c"]);
        assert_eq!(
            posix_components("/a\\b/C:literal/./child/../tail"),
            ["a\\b", "C:literal", "tail"]
        );
    }

    #[test]
    fn posix_components_resolve_dot_and_dotdot() {
        assert_eq!(posix_components("/./foo"), ["foo"]);
        assert_eq!(posix_components("/foo/./bar"), ["foo", "bar"]);
        assert_eq!(posix_components("/foo/../bar"), ["bar"]);
        assert_eq!(posix_components("/foo/bar/.."), ["foo"]);
        // `..` beyond the root is clamped rather than escaping it.
        assert_eq!(posix_components("/../../foo"), ["foo"]);
    }

    #[test]
    fn owned_utf8_decoder_reuses_valid_storage_and_repairs_invalid_names() {
        let bytes = b"hello".to_vec();
        let allocation = bytes.as_ptr();
        let decoded = string_from_bytes(bytes);
        assert_eq!(decoded, "hello");
        assert_eq!(decoded.as_ptr(), allocation);

        assert_eq!(string_from_bytes(vec![b'a', 0xff, b'b']), "a\u{fffd}b");
    }
}
