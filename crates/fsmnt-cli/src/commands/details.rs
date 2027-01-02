//! What a filesystem knows about a file beside its content, for `list` and `extract`.

use fsmnt::{Detail, DetailMask, FileKind, FsDetails, FsError, TargetFilesystem};
use serde::Serialize;

/// The facts of a file, as an object of JSON.
///
/// A key with `null` is a fact that the filesystem does not have for this file. A fact that
/// this program does not read is in `unknown` too.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Facts {
    /// `file`, `directory`, `symlink`, `pipe`, `socket`, `char_device` or `block_device`.
    #[serde(rename = "type")]
    kind: Option<&'static str>,
    /// The twelve bits of the rights, in octal digits.
    mode: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    /// The number of names of the file.
    links: Option<u64>,
    /// The major and the minor number of a device.
    device: Option<[u32; 2]>,
    /// Number of the file in its filesystem.
    file_id: Option<u64>,
    /// Time of the last change of the metadata, in RFC 3339 form.
    changed: Option<String>,
    /// The facts that this program does not read from this filesystem.
    unknown: Vec<&'static str>,
}

const fn kind_name(kind: FileKind) -> &'static str {
    match kind {
        FileKind::File => "file",
        FileKind::Directory => "directory",
        FileKind::Symlink => "symlink",
        FileKind::Pipe => "pipe",
        FileKind::Socket => "socket",
        FileKind::CharDevice => "char_device",
        FileKind::BlockDevice => "block_device",
        _ => "other",
    }
}

impl Facts {
    pub(crate) fn of(details: &FsDetails) -> Self {
        let mut unknown = Vec::new();
        Self {
            kind: known("type", details.kind, &mut unknown).map(kind_name),
            mode: known("mode", details.mode, &mut unknown).map(|mode| format!("{mode:04o}")),
            uid: known("uid", details.uid, &mut unknown),
            gid: known("gid", details.gid, &mut unknown),
            links: known("links", details.links, &mut unknown),
            device: known("device", details.device, &mut unknown)
                .map(|device| [device.major, device.minor]),
            file_id: known("file_id", details.file_id, &mut unknown),
            changed: known("changed", details.changed, &mut unknown).map(|time| time.to_rfc3339()),
            unknown,
        }
    }

    /// Notes a fact that the filesystem can have and that this program does not read.
    pub(crate) fn add_unknown(&mut self, name: &'static str) {
        self.unknown.push(name);
    }
}

fn known<T>(name: &'static str, fact: Detail<T>, unknown: &mut Vec<&'static str>) -> Option<T> {
    if matches!(fact, Detail::Unknown) {
        unknown.push(name);
    }
    fact.known()
}

/// Reads all facts about the entry at `path`.
///
/// # Errors
///
/// Returns an error if the entry cannot be read.
pub(crate) fn read(filesystem: &dyn TargetFilesystem, path: &str) -> Result<FsDetails, FsError> {
    filesystem.details(path.into(), DetailMask::all())
}

/// Returns the type and the rights in the form of `ls`.
fn mode_text(details: &FsDetails) -> String {
    let kind = match details.kind {
        Detail::Known(FileKind::File) => '-',
        Detail::Known(FileKind::Directory) => 'd',
        Detail::Known(FileKind::Symlink) => 'l',
        Detail::Known(FileKind::Pipe) => 'p',
        Detail::Known(FileKind::Socket) => 's',
        Detail::Known(FileKind::CharDevice) => 'c',
        Detail::Known(FileKind::BlockDevice) => 'b',
        _ => '?',
    };
    let Some(mode) = details.mode.known() else {
        let sign = if matches!(details.mode, Detail::Absent) {
            '-'
        } else {
            '?'
        };
        return format!("{kind} {sign}");
    };
    let mut text = String::from(kind);
    // The bits for another owner, another group and a shared directory change the sign for
    // the right to run the file.
    for (shift, special, signs) in [(6, 0o4000, "sS"), (3, 0o2000, "sS"), (0, 0o1000, "tT")] {
        let rights = mode >> shift;
        text.push(if rights & 4 != 0 { 'r' } else { '-' });
        text.push(if rights & 2 != 0 { 'w' } else { '-' });
        let runs = rights & 1 != 0;
        text.push(match (mode & special != 0, runs) {
            (false, false) => '-',
            (false, true) => 'x',
            (true, runs) => char::from(signs.as_bytes()[usize::from(!runs)]),
        });
    }
    text
}

fn text<T: ToString>(fact: Detail<T>) -> String {
    match fact {
        Detail::Known(value) => value.to_string(),
        Detail::Absent => "-".to_owned(),
        Detail::Unknown => "?".to_owned(),
    }
}

/// Returns the type, the rights, the owner, the group and the number of names, as the start
/// of a line. An entry that cannot be read has only `?`.
pub(crate) fn columns(details: Option<&FsDetails>) -> String {
    let unread = FsDetails::default();
    let details = details.unwrap_or(&unread);
    format!(
        "{} {} {} {}",
        mode_text(details),
        text(details.uid),
        text(details.gid),
        text(details.links)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rights_have_the_form_of_ls() {
        let mut details = FsDetails::default();
        assert_eq!(columns(Some(&details)), "? ? ? ? ?");
        details.kind = Detail::Known(FileKind::File);
        for (mode, expected) in [
            (0o4751, "-rwsr-x--x"),
            (0o2640, "-rw-r-S---"),
            (0o1777, "-rwxrwxrwt"),
            (0o1000, "---------T"),
        ] {
            details.mode = Detail::Known(mode);
            assert_eq!(mode_text(&details), expected);
        }
        details.mode = Detail::Absent;
        details.uid = Detail::Absent;
        assert_eq!(columns(Some(&details)), "- - - ? ?");
    }
}
