//! What a new file is, and its attributes.

use alloc::vec::Vec;

use super::bytes::put;
use super::reparse::{self, junction, symbolic_link, tagged, wsl_link};
use crate::error::Result;
use crate::structured_values::NtfsFileAttributeFlags as Flags;
use crate::time::NtfsTime;

/// What a new file is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtfsNewKind<'a> {
    /// An empty file.
    File,
    /// An empty directory.
    Directory,
    /// A symbolic link of Windows.
    SymbolicLink {
        /// A path from the directory of the link, or an absolute path that starts with a
        /// drive letter or a server.
        target: &'a str,
        /// Whether the target is a directory, because Windows needs that.
        is_directory: bool,
    },
    /// A junction, a directory that leads to another one.
    Junction {
        /// An absolute path that starts with a drive letter.
        target: &'a str,
    },
    /// A symbolic link of WSL, which Windows itself does not follow. It keeps all bytes.
    WslLink {
        /// The path of Linux.
        target: &'a [u8],
    },
    /// A named pipe of WSL.
    Pipe,
    /// A socket of Unix.
    Socket,
    /// A device of WSL that gives characters.
    CharDevice {
        /// The number of the driver.
        major: u32,
        /// The number of the device.
        minor: u32,
    },
    /// A device of WSL that gives blocks.
    BlockDevice {
        /// The number of the driver.
        major: u32,
        /// The number of the device.
        minor: u32,
    },
}

/// A new file with its attributes, for [`NtfsWriter::create`](super::NtfsWriter::create).
#[derive(Clone, Copy, Debug)]
pub struct NtfsCreate<'a> {
    /// What to make.
    pub kind: NtfsNewKind<'a>,
    /// The attributes, with the limit of [`NtfsAttributeChange::set`](super::NtfsAttributeChange::set). A file also gets
    /// [`ARCHIVE`](Flags::ARCHIVE).
    pub attributes: Flags,
    /// The creation time. `None` is the time of the operation, for each of the times.
    pub created: Option<NtfsTime>,
    /// The time of the last content change.
    pub modified: Option<NtfsTime>,
    /// The time of the last access.
    pub accessed: Option<NtfsTime>,
    /// The parts of a self-relative security descriptor that replace the inherited ones.
    pub security: Option<&'a [u8]>,
    /// The names and values of the extended attributes.
    pub extended: &'a [(&'a [u8], &'a [u8])],
}

impl<'a> NtfsCreate<'a> {
    /// Describes a file with the default attributes.
    #[must_use]
    pub const fn new(kind: NtfsNewKind<'a>) -> Self {
        Self {
            kind,
            attributes: Flags::empty(),
            created: None,
            modified: None,
            accessed: None,
            security: None,
            extended: &[],
        }
    }

    pub(super) fn is_directory(&self) -> bool {
        match self.kind {
            NtfsNewKind::Directory | NtfsNewKind::Junction { .. } => true,
            NtfsNewKind::SymbolicLink { is_directory, .. } => is_directory,
            _ => false,
        }
    }

    /// Returns the value of the reparse point, if the file has one.
    pub(super) fn reparse_point(&self) -> Result<Option<Vec<u8>>> {
        Ok(Some(match self.kind {
            NtfsNewKind::File | NtfsNewKind::Directory => return Ok(None),
            NtfsNewKind::SymbolicLink { target, .. } => symbolic_link(target)?,
            NtfsNewKind::Junction { target } => junction(target)?,
            NtfsNewKind::WslLink { target } => wsl_link(target)?,
            NtfsNewKind::Pipe => tagged(reparse::PIPE, 0)?,
            NtfsNewKind::Socket => tagged(reparse::SOCKET, 0)?,
            NtfsNewKind::CharDevice { .. } => tagged(reparse::CHAR_DEVICE, 0)?,
            NtfsNewKind::BlockDevice { .. } => tagged(reparse::BLOCK_DEVICE, 0)?,
        }))
    }

    /// Returns the value of `$LXDEV` for a device.
    pub(super) fn device(&self) -> Option<[u8; 8]> {
        let (NtfsNewKind::CharDevice { major, minor } | NtfsNewKind::BlockDevice { major, minor }) =
            self.kind
        else {
            return None;
        };
        let mut value = [0; 8];
        put(&mut value, 0, &major.to_le_bytes());
        put(&mut value, 4, &minor.to_le_bytes());
        Some(value)
    }
}
