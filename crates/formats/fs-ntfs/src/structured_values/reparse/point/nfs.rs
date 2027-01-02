use super::{
    FromBytes, NFS_DEVICE_DATA_SIZE, NFS_REPARSE_DATA_HEADER_SIZE, NfsDeviceData,
    NfsReparseDataHeader, NtfsError, NtfsPosition, NtfsReparsePoint, Result, nfs_types,
    reparse_tags, try_to_vec,
};
use crate::helpers::utf16le_units;

/// Parsed NFS reparse point representing a POSIX special file.
///
/// NFS reparse points encode POSIX file types not native to NTFS. The
/// reparse data contains an 8-byte type field followed by type-specific
/// data.
///
/// Reference: [MS-FSCC] 2.1.2.6
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NtfsNfsReparsePoint {
    /// POSIX symbolic link with a Unicode (UTF-16LE) target path.
    SymbolicLink {
        /// Target path as UTF-16LE bytes (not null-terminated).
        target: alloc::vec::Vec<u8>,
    },
    /// Character special device with major and minor numbers.
    CharacterDevice {
        /// Major device number.
        major: u32,
        /// Minor device number.
        minor: u32,
    },
    /// Block special device with major and minor numbers.
    BlockDevice {
        /// Major device number.
        major: u32,
        /// Minor device number.
        minor: u32,
    },
    /// FIFO (named pipe).
    Fifo,
    /// Socket.
    Socket,
}

impl NtfsNfsReparsePoint {
    pub(super) fn from_reparse_point(reparse_point: &NtfsReparsePoint) -> Result<Self> {
        if reparse_point.tag != reparse_tags::NFS {
            return Err(NtfsError::ReparseTagMismatch {
                position: NtfsPosition::none(),
                expected: reparse_tags::NFS,
                actual: reparse_point.tag,
            });
        }

        let data = reparse_point.data();
        if data.len() < NFS_REPARSE_DATA_HEADER_SIZE {
            return Err(NtfsError::InvalidReparsePointData {
                position: NtfsPosition::none(),
                reason: "NFS reparse data too small for header",
            });
        }

        let header = NfsReparseDataHeader::read_from_bytes(&data[..NFS_REPARSE_DATA_HEADER_SIZE])
            .map_err(|_| NtfsError::InvalidReparsePointData {
            position: NtfsPosition::none(),
            reason: "failed to parse NFS reparse header",
        })?;

        let nfs_type = header.nfs_type.get();
        let payload = &data[NFS_REPARSE_DATA_HEADER_SIZE..];

        match nfs_type {
            nfs_types::NFS_SPECFILE_LNK => Ok(Self::SymbolicLink {
                target: try_to_vec(payload)?,
            }),
            nfs_types::NFS_SPECFILE_CHR => {
                if payload.len() < NFS_DEVICE_DATA_SIZE {
                    return Err(NtfsError::InvalidReparsePointData {
                        position: NtfsPosition::none(),
                        reason: "NFS character device data too small",
                    });
                }
                let dev = NfsDeviceData::read_from_bytes(&payload[..NFS_DEVICE_DATA_SIZE])
                    .map_err(|_| NtfsError::InvalidReparsePointData {
                        position: NtfsPosition::none(),
                        reason: "failed to parse NFS character device data",
                    })?;
                Ok(Self::CharacterDevice {
                    major: dev.major.get(),
                    minor: dev.minor.get(),
                })
            }
            nfs_types::NFS_SPECFILE_BLK => {
                if payload.len() < NFS_DEVICE_DATA_SIZE {
                    return Err(NtfsError::InvalidReparsePointData {
                        position: NtfsPosition::none(),
                        reason: "NFS block device data too small",
                    });
                }
                let dev = NfsDeviceData::read_from_bytes(&payload[..NFS_DEVICE_DATA_SIZE])
                    .map_err(|_| NtfsError::InvalidReparsePointData {
                        position: NtfsPosition::none(),
                        reason: "failed to parse NFS block device data",
                    })?;
                Ok(Self::BlockDevice {
                    major: dev.major.get(),
                    minor: dev.minor.get(),
                })
            }
            nfs_types::NFS_SPECFILE_FIFO => Ok(Self::Fifo),
            nfs_types::NFS_SPECFILE_SOCK => Ok(Self::Socket),
            _ => Err(NtfsError::InvalidReparsePointData {
                position: NtfsPosition::none(),
                reason: "unknown NFS special file type",
            }),
        }
    }

    /// Returns the NFS type constant for this reparse point.
    #[must_use]
    pub fn nfs_type(&self) -> u64 {
        match self {
            Self::SymbolicLink { .. } => nfs_types::NFS_SPECFILE_LNK,
            Self::CharacterDevice { .. } => nfs_types::NFS_SPECFILE_CHR,
            Self::BlockDevice { .. } => nfs_types::NFS_SPECFILE_BLK,
            Self::Fifo => nfs_types::NFS_SPECFILE_FIFO,
            Self::Socket => nfs_types::NFS_SPECFILE_SOCK,
        }
    }

    /// Returns the symlink target as raw UTF-16LE bytes.
    ///
    /// Returns `None` if this is not a symbolic link.
    #[must_use]
    pub fn target_path_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::SymbolicLink { target } => Some(target),
            _ => None,
        }
    }

    /// Decodes the symlink target to a String.
    ///
    /// Returns `None` if this is not a symbolic link.
    #[must_use]
    pub fn target_path(&self) -> Option<Result<alloc::string::String>> {
        match self {
            Self::SymbolicLink { target } => Some(decode_utf16le(target)),
            _ => None,
        }
    }

    /// Returns the major device number.
    ///
    /// Returns `None` if this is not a character or block device.
    #[must_use]
    pub fn major(&self) -> Option<u32> {
        match self {
            Self::CharacterDevice { major, .. } | Self::BlockDevice { major, .. } => Some(*major),
            _ => None,
        }
    }

    /// Returns the minor device number.
    ///
    /// Returns `None` if this is not a character or block device.
    #[must_use]
    pub fn minor(&self) -> Option<u32> {
        match self {
            Self::CharacterDevice { minor, .. } | Self::BlockDevice { minor, .. } => Some(*minor),
            _ => None,
        }
    }
}

/// Returns the strings of a list of UTF-16LE strings. U+0000 ends each one, but
/// the last one can do without.
pub(super) fn split_utf16le_null_terminated(data: &[u8]) -> Result<impl Iterator<Item = &[u8]>> {
    let (units, []) = data.as_chunks::<2>() else {
        return Err(NtfsError::InvalidReparsePointData {
            position: NtfsPosition::none(),
            reason: "UTF-16LE string data has odd number of bytes",
        });
    };
    Ok(units.split_inclusive(|unit| *unit == [0, 0]).map(|string| {
        string
            .strip_suffix(&[[0, 0]])
            .unwrap_or(string)
            .as_flattened()
    }))
}

/// Decodes UTF-16LE bytes to a String.
pub(in crate::structured_values::reparse) fn decode_utf16le(
    bytes: &[u8],
) -> Result<alloc::string::String> {
    use alloc::string::String;

    if !bytes.len().is_multiple_of(2) {
        return Err(NtfsError::InvalidReparsePointData {
            position: NtfsPosition::none(),
            reason: "UTF-16LE data has odd number of bytes",
        });
    }

    char::decode_utf16(utf16le_units(bytes)).try_fold(String::new(), |mut text, character| {
        let character = character.map_err(|_| NtfsError::InvalidReparsePointData {
            position: NtfsPosition::none(),
            reason: "invalid UTF-16LE data",
        })?;
        text.try_reserve(character.len_utf8())?;
        text.push(character);
        Ok(text)
    })
}
