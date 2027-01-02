//! Mechanics shared by the format-specific adapters.

#[cfg(any(feature = "exfat", feature = "fat"))]
mod deleted;
mod error;
mod filesystem;
mod read;
#[cfg(any(feature = "ext", feature = "ntfs"))]
mod read_ahead;
#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) mod slots;
#[cfg(any(feature = "exfat", feature = "fat"))]
mod writable;

#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) use deleted::deleted_files;
pub(crate) use error::{AtPath, FormatError};
pub use filesystem::FormatFilesystem;
#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) use filesystem::root_metadata;
pub(crate) use filesystem::{Format, ListVisitor, NodeKind};
#[cfg(any(feature = "exfat", feature = "ext", feature = "fat", feature = "ntfs"))]
pub(crate) use read::read_available;
#[cfg(any(feature = "ext", feature = "ntfs"))]
pub(crate) use read::read_full_at;
#[cfg(any(feature = "btrfs", feature = "qnx6"))]
pub(crate) use read::read_link_target;
#[cfg(feature = "ext")]
pub(crate) use read_ahead::with_planned_reads;
#[cfg(feature = "ntfs")]
pub(crate) use read_ahead::with_read_ahead;
#[cfg(any(feature = "exfat", feature = "fat"))]
pub use writable::WritableVolume;
#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) use writable::{VolumeWriter, WritableFormat, fat_error, open_writable, volume_writer};

#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs", feature = "qnx6"))]
use alloc::{string::String, vec::Vec};

#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs"))]
use fsmnt_parser_core::memory::try_path_names;
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs", feature = "qnx6"))]
use fsmnt_parser_core::memory::{OutOfMemory, try_lossy_string};
#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "ext",
    feature = "f2fs",
    feature = "ntfs",
    feature = "qnx6",
))]
use fsmnt_vfs::FsEntryFlags;
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs"))]
use fsmnt_vfs::{FsMetadata, FsTreeBuilder, TreeMetadata};

/// The flags of an entry that only differ for a symbolic link.
#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "ext",
    feature = "f2fs",
    feature = "ntfs",
    feature = "qnx6",
))]
pub(crate) fn link_flags(is_link: bool) -> FsEntryFlags {
    let mut flags = FsEntryFlags::empty();
    flags.set(FsEntryFlags::REPARSE_POINT, is_link);
    flags
}

/// Adds an entry whose name is in the bytes of the volume.
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs"))]
pub(crate) fn add_to_tree(
    builder: &mut FsTreeBuilder,
    id: u64,
    parent: u64,
    name: &[u8],
    metadata: TreeMetadata,
) -> Result<(), OutOfMemory> {
    if let Ok(name) = str::from_utf8(name) {
        builder.add(id, parent, name, metadata);
    } else {
        let name = try_lossy_string(name)?;
        builder.add(id, parent, &name, metadata);
    }
    Ok(())
}

/// What a tree needs from the metadata of the file `file_id`.
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs"))]
pub(crate) fn tree_metadata(
    file_id: u64,
    metadata: &FsMetadata,
    flags: FsEntryFlags,
) -> TreeMetadata {
    TreeMetadata {
        file_id: Some(file_id),
        is_dir: metadata.is_dir,
        size: metadata.size,
        allocated: metadata.allocated,
        modified: metadata.modified,
        flags,
    }
}

/// Split a POSIX path into byte-exact components, resolving `.` and `..`
/// lexically.
///
/// Unlike [`fsmnt_vfs::normalize_path`], every non-`/` byte is preserved
/// verbatim: ext and Btrfs permit `\` and `:` in filenames, so rewriting them
/// would make those entries unopenable.
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs"))]
pub(crate) fn posix_components(path: &str) -> Result<Vec<&str>, OutOfMemory> {
    try_path_names(path, &['/'])
}

/// Decode owned UTF-8 bytes without reallocating the common valid case.
///
/// Filesystems that permit arbitrary or damaged names still receive lossy
/// replacement characters, while conforming UTF-8 names transfer their
/// existing allocation directly into the returned string.
#[cfg(any(feature = "btrfs", feature = "ext", feature = "f2fs", feature = "qnx6"))]
pub(crate) fn string_from_bytes(bytes: Vec<u8>) -> Result<String, OutOfMemory> {
    String::from_utf8(bytes).or_else(|invalid| try_lossy_string(invalid.as_bytes()))
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;

    fn components(path: &str) -> Vec<&str> {
        posix_components(path).expect("memory")
    }

    #[test]
    fn posix_components_handle_root_and_empty_paths() {
        assert_eq!(components(""), [] as [&str; 0]);
        assert_eq!(components("/"), [] as [&str; 0]);
    }

    #[test]
    fn posix_components_collapse_separators() {
        assert_eq!(components("/foo/bar"), ["foo", "bar"]);
        assert_eq!(components("foo/bar"), ["foo", "bar"]);
        assert_eq!(components("//foo///bar//"), ["foo", "bar"]);
    }

    #[test]
    fn posix_components_preserve_backslash_and_colon() {
        // Both are legal filename bytes on ext and Btrfs; the
        // Windows-oriented normalisation must not be applied here.
        assert_eq!(components("/a\\b"), ["a\\b"]);
        assert_eq!(components("/C:literal"), ["C:literal"]);
        assert_eq!(components("/foo/a:b:c"), ["foo", "a:b:c"]);
        assert_eq!(
            components("/a\\b/C:literal/./child/../tail"),
            ["a\\b", "C:literal", "tail"]
        );
    }

    #[test]
    fn posix_components_resolve_dot_and_dotdot() {
        assert_eq!(components("/./foo"), ["foo"]);
        assert_eq!(components("/foo/./bar"), ["foo", "bar"]);
        assert_eq!(components("/foo/../bar"), ["bar"]);
        assert_eq!(components("/foo/bar/.."), ["foo"]);
        // `..` beyond the root is clamped rather than escaping it.
        assert_eq!(components("/../../foo"), ["foo"]);
    }

    #[test]
    fn owned_utf8_decoder_reuses_valid_storage_and_repairs_invalid_names() {
        let bytes = b"hello".to_vec();
        let allocation = bytes.as_ptr();
        let decoded = string_from_bytes(bytes).expect("memory");
        assert_eq!(decoded, "hello");
        assert_eq!(decoded.as_ptr(), allocation);

        assert_eq!(
            string_from_bytes(vec![b'a', 0xff, b'b']).expect("memory"),
            "a\u{fffd}b"
        );
    }
}
