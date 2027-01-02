//! Paths with a named stream: `directory/file:stream`.

use dokan::{NtStatus, OperationResult};

/// The type of each stream that a program can open.
const DATA: &str = "$DATA";

/// Returns the file of a path in the form of [`normalized`], and the stream.
pub(super) fn split(path: &str) -> (&str, Option<&str>) {
    match path.split_once(':') {
        Some((file, stream)) => (file, Some(stream)),
        None => (path, None),
    }
}

/// Removes the type of a stream, and the whole stream if it is the content of the file.
pub(super) fn normalized(path: Box<str>) -> OperationResult<Box<str>> {
    const INVALID: NtStatus = NtStatus::OBJECT_NAME_INVALID;
    let Some((file, stream)) = path.split_once(':') else {
        return Ok(path);
    };
    if stream.contains('/') {
        return Err(INVALID);
    }
    match stream.split_once(':') {
        None if stream.is_empty() => Err(INVALID),
        None => Ok(path),
        Some((_, kind)) if !kind.eq_ignore_ascii_case(DATA) => Err(INVALID),
        Some(("", _)) => Ok(file.into()),
        Some((name, _)) => Ok(format!("{file}:{name}").into()),
    }
}

/// Returns the name of a stream as a listing of Windows has it. An empty name is the
/// content of the file.
pub(super) fn listed(name: &str) -> String {
    format!(":{name}:{DATA}")
}

/// Returns whether two names are one stream. NTFS ignores the case.
pub(super) fn is_same(first: &str, second: &str) -> bool {
    let (first, second) = (first.chars(), second.chars());
    first
        .flat_map(char::to_lowercase)
        .eq(second.flat_map(char::to_lowercase))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_form_of_a_stream_is_one_path() {
        for (path, expected) in [
            ("dir/file", Some("dir/file")),
            ("dir/file:name", Some("dir/file:name")),
            ("dir/file:name:$data", Some("dir/file:name")),
            ("dir/file::$DATA", Some("dir/file")),
            (":root", Some(":root")),
            ("file:", None),
            ("file::", None),
            ("dir:name/file", None),
            ("file:name:$INDEX_ALLOCATION", None),
            ("file:a:b:$DATA", None),
        ] {
            assert_eq!(normalized(path.into()).ok().as_deref(), expected, "{path}");
        }
        assert_eq!(split("dir/file:name"), ("dir/file", Some("name")));
        assert_eq!(listed(""), "::$DATA");
        assert!(is_same("Zone.Identifier", "zone.IDENTIFIER"));
    }
}
