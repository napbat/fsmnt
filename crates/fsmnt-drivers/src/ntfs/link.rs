//! The symbolic links and junctions of Windows, and the links of WSL.

use alloc::vec::Vec;

use fs_ntfs::structured_values::{NtfsReparsePoint, NtfsReparseTag};
use fs_ntfs::{NtfsError, NtfsFile};
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::memory::{OutOfMemory, try_to_vec};

/// The start of an absolute path in the form of the Windows kernel.
const KERNEL_PREFIX: &str = r"\??\";

/// Return whether a reparse point with this tag is a link to another path.
///
/// The other kinds, such as a file of `OneDrive` or a compressed file, are files.
pub(super) fn is_link(tag: u32) -> bool {
    matches!(
        NtfsReparseTag::from_u32(tag),
        NtfsReparseTag::SymbolicLink | NtfsReparseTag::MountPoint | NtfsReparseTag::LxSymlink
    )
}

/// Return where a file leads, if it is a link.
pub(super) fn of<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NtfsError> {
    match file.reparse_point(reader) {
        Some(point) => target(&point?),
        None => Ok(None),
    }
}

/// Return where a link leads, or `None` for another kind of reparse point.
///
/// A relative target of Windows gets `/` as its separator, like each path of a
/// filesystem here. An absolute one names a drive, so it stays as it is.
pub(super) fn target(point: &NtfsReparsePoint) -> Result<Option<Vec<u8>>, NtfsError> {
    let (mut target, is_relative) = match point.tag_type() {
        NtfsReparseTag::SymbolicLink => {
            let link = point.as_symbolic_link()?;
            let target = shown(&link.print_name()?, &link.substitute_name()?)?;
            (target, link.is_relative())
        }
        NtfsReparseTag::MountPoint => {
            let link = point.as_mount_point()?;
            (shown(&link.print_name()?, &link.substitute_name()?)?, false)
        }
        NtfsReparseTag::LxSymlink => {
            let target = try_to_vec(point.as_lx_symlink()?.target_path_bytes())?;
            return Ok(Some(target));
        }
        _ => return Ok(None),
    };
    if is_relative {
        for byte in target.iter_mut().filter(|byte| **byte == b'\\') {
            *byte = b'/';
        }
    }
    Ok(Some(target))
}

/// The print name is for people, and a program can leave it out.
fn shown(print_name: &str, substitute_name: &str) -> Result<Vec<u8>, OutOfMemory> {
    let name = if print_name.is_empty() {
        substitute_name
            .strip_prefix(KERNEL_PREFIX)
            .unwrap_or(substitute_name)
    } else {
        print_name
    };
    try_to_vec(name.as_bytes())
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use fs_ntfs::structured_values::{NtfsReparsePoint, reparse_tags};
    use fs_ntfs::types::NtfsPosition;

    use super::{is_link, target};

    fn point(tag: u32, data: &[u8]) -> NtfsReparsePoint {
        let length = u16::try_from(data.len()).expect("length");
        let bytes = [&tag.to_le_bytes(), &length.to_le_bytes()[..], &[0; 2], data].concat();
        NtfsReparsePoint::from_bytes(&bytes, NtfsPosition::none()).expect("reparse point")
    }

    /// The data of a Windows link: the places of both names, then the names.
    fn names(substitute: &str, print: &str, flags: Option<u32>) -> Vec<u8> {
        let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let (substitute, print): (Vec<u8>, Vec<u8>) = (utf16(substitute), utf16(print));
        let length = |bytes: &[u8]| u16::try_from(bytes.len()).expect("length").to_le_bytes();
        let mut data = [
            [0; 2],
            length(&substitute),
            length(&substitute),
            length(&print),
        ]
        .concat();
        data.extend(flags.iter().flat_map(|flags| flags.to_le_bytes()));
        data.extend(substitute);
        data.extend(print);
        data
    }

    #[test]
    fn each_kind_of_link_tells_its_target() {
        let wsl = [&2_u32.to_le_bytes()[..], b"/etc/a\\b"].concat();
        for (name, tag, data, expected) in [
            (
                "relative",
                reparse_tags::SYMLINK,
                names(r"..\a\b", r"..\a\b", Some(1)),
                Some(&b"../a/b"[..]),
            ),
            (
                "absolute",
                reparse_tags::SYMLINK,
                names(r"\??\C:\a", r"C:\a", Some(0)),
                Some(br"C:\a"),
            ),
            (
                "junction without a print name",
                reparse_tags::MOUNT_POINT,
                names(r"\??\C:\a", "", None),
                Some(br"C:\a"),
            ),
            ("WSL", reparse_tags::LX_SYMLINK, wsl, Some(br"/etc/a\b")),
            ("OneDrive", reparse_tags::CLOUD, vec![0; 16], None),
        ] {
            assert_eq!(is_link(tag), expected.is_some(), "{name}");
            let found = target(&point(tag, &data)).expect("valid data");
            assert_eq!(found.as_deref(), expected, "{name}");
        }
    }
}
