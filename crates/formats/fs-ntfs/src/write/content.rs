//! The content of an open stream: where its bytes are.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_to_vec;

#[cfg(feature = "compression")]
use super::attribute::COMPRESSED;
use super::attribute::{Attribute, Body, ENCRYPTED, SPARSE, kind};
use super::bytes::{narrow, u32_at, wide};
use super::directory::file_attributes;
use super::inode::Inode;
use super::runs::Runs;
use super::volume::Volume;
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, Write};
use crate::structured_values::NtfsFileAttributeFlags;
#[cfg(feature = "compression")]
use crate::{NtfsAttributeValueOwned, NtfsWofAttributeValue};

const WOF_TAG: u32 = 0x8000_0017;
#[cfg(feature = "compression")]
const WOF_STREAM: &str = "WofCompressedData";

#[derive(Debug)]
pub(super) enum Storage {
    /// The bytes are in the file record.
    Record(Vec<u8>),
    Clusters {
        runs: Runs,
        /// The bytes after this offset read as zeros.
        valid: u64,
        unit: u8,
    },
    #[cfg(feature = "compression")]
    Compressed(NtfsAttributeValueOwned),
    #[cfg(feature = "compression")]
    Wof(NtfsWofAttributeValue),
    /// This build cannot decompress the stream.
    #[cfg(not(feature = "compression"))]
    Unreadable,
    Directory,
}

#[derive(Debug)]
pub(super) struct Content {
    pub(super) storage: Storage,
    pub(super) size: u64,
    /// Whether a new part that nobody wrote becomes a hole.
    pub(super) is_sparse: bool,
    is_encrypted: bool,
    /// Whether a filter of Windows stores the data in another stream.
    is_wof: bool,
}

impl Content {
    /// Describes the stream `name` of a file.
    pub(super) fn of<T: Read + Seek>(
        volume: &Volume,
        fs: &mut T,
        inode: &Inode,
        name: &[u8],
    ) -> Result<Self> {
        let attributes = file_attributes(inode);
        let tag = inode
            .value(kind::REPARSE_POINT)
            .and_then(|value| u32_at(value, 0));
        let is_wof = name.is_empty() && tag == Some(WOF_TAG);
        let mut content = Self {
            storage: Storage::Directory,
            size: 0,
            is_sparse: false,
            is_encrypted: false,
            is_wof,
        };
        let Some(attribute) = inode.find(kind::DATA, name) else {
            if inode.is_directory() && name.is_empty() {
                return Ok(content);
            }
            return Err(NtfsError::NotFound);
        };
        content.size = attribute.size();
        content.is_encrypted = attribute.flags & ENCRYPTED != 0;
        content.is_sparse = match &attribute.body {
            Body::Resident(_) => {
                name.is_empty() && attributes.contains(NtfsFileAttributeFlags::SPARSE_FILE)
            }
            Body::Mapped(_) => attribute.flags & SPARSE != 0,
        };
        #[cfg(feature = "compression")]
        if is_wof && let Some(value) = wof_value(volume, fs, inode, attribute)? {
            content.size = value.len();
            content.storage = Storage::Wof(value);
            return Ok(content);
        }
        #[cfg(not(feature = "compression"))]
        let _ = (volume, fs);
        content.storage = storage(volume, attribute)?;
        Ok(content)
    }

    /// Checks that the writer can change the stream.
    pub(super) fn check_writable(&self) -> Result<()> {
        if self.is_wof {
            return Err(NtfsError::WofFile);
        }
        if self.is_encrypted {
            return Err(NtfsError::EncryptedFile);
        }
        match &self.storage {
            Storage::Record(_) | Storage::Clusters { .. } => Ok(()),
            Storage::Directory => Err(NtfsError::IsADirectory),
            #[cfg(feature = "compression")]
            Storage::Compressed(_) | Storage::Wof(_) => Err(NtfsError::CompressedFile),
            #[cfg(not(feature = "compression"))]
            Storage::Unreadable => Err(NtfsError::CompressedFile),
        }
    }

    pub(super) fn read<T: Read + Seek>(
        &self,
        fs: &mut T,
        cluster_size: u64,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let rest = self.size.saturating_sub(offset).min(wide(buffer.len()));
        let buffer = &mut buffer[..narrow(rest)?];
        if buffer.is_empty() && !matches!(self.storage, Storage::Directory) {
            return Ok(0);
        }
        match &self.storage {
            Storage::Record(value) => {
                let start = narrow(offset)?;
                buffer.copy_from_slice(&value[start..start + buffer.len()]);
            }
            Storage::Clusters { runs, valid, .. } => {
                let valid = narrow(valid.saturating_sub(offset).min(rest))?;
                let (stored, zeros) = buffer.split_at_mut(valid);
                zeros.fill(0);
                runs.read(fs, cluster_size, offset, stored)?;
            }
            #[cfg(feature = "compression")]
            Storage::Compressed(value) => return value.read_at(fs, offset, buffer),
            #[cfg(feature = "compression")]
            Storage::Wof(value) => return value.read_at(offset, buffer),
            #[cfg(not(feature = "compression"))]
            Storage::Unreadable => return Err(NtfsError::CompressedFile),
            Storage::Directory => return Err(NtfsError::IsADirectory),
        }
        Ok(buffer.len())
    }

    /// Writes the part of `data` whose clusters have valid data, or the other part.
    /// `runs` are all clusters after the write.
    pub(super) fn write_part<T: Write + Seek>(
        &self,
        fs: &mut T,
        cluster_size: u64,
        runs: &Runs,
        (offset, data): (u64, &[u8]),
        is_stored: bool,
    ) -> Result<()> {
        let end = offset + wide(data.len());
        let mut write = |start: u64, stop: u64| {
            let part = &data[narrow(start - offset)?..narrow(stop - offset)?];
            runs.write(fs, cluster_size, start, part)
        };
        let Storage::Clusters {
            runs: old, valid, ..
        } = &self.storage
        else {
            return if is_stored {
                Ok(())
            } else {
                write(offset, end)
            };
        };
        let valid_end = end.min(*valid).max(offset);
        let (first, last) = (offset / cluster_size, valid_end.div_ceil(cluster_size));
        old.for_range(first, last, |vcn, run| {
            let start = offset.max(vcn * cluster_size);
            let stop = valid_end.min((vcn + run.length) * cluster_size);
            if run.lcn.is_some() == is_stored && start < stop {
                write(start, stop)?;
            }
            Ok(())
        })?;
        if !is_stored && valid_end < end {
            write(valid_end, end)?;
        }
        Ok(())
    }

    /// Whether the clusters of `offset..end` exist and have valid data, so that
    /// a write there changes no metadata.
    pub(super) fn is_stored(&self, cluster_size: u64, offset: u64, end: u64) -> bool {
        match &self.storage {
            Storage::Clusters { runs, valid, .. } => {
                end <= *valid
                    && !runs.has_hole_in(offset / cluster_size, end.div_ceil(cluster_size))
            }
            _ => false,
        }
    }
}

fn storage(volume: &Volume, attribute: &Attribute) -> Result<Storage> {
    let mapped = match &attribute.body {
        Body::Resident(value) => return Ok(Storage::Record(try_to_vec(value)?)),
        Body::Mapped(mapped) => mapped,
    };
    #[cfg(feature = "compression")]
    if attribute.flags & COMPRESSED != 0 {
        let value = NtfsAttributeValueOwned::from_units(
            mapped.runs.to_map(volume.cluster_size)?,
            mapped.size,
            mapped.initialized,
            mapped.unit_clusters() * volume.cluster_size,
        )?;
        return Ok(Storage::Compressed(value));
    }
    #[cfg(not(feature = "compression"))]
    if attribute.flags & super::attribute::COMPRESSED != 0 {
        let _ = volume;
        return Ok(Storage::Unreadable);
    }
    Ok(Storage::Clusters {
        runs: mapped.runs.try_clone()?,
        valid: mapped.initialized,
        unit: mapped.unit,
    })
}

/// Reads the compressed stream of a file that Windows compressed with its
/// overlay filter. Another program than Windows can have removed the stream.
#[cfg(feature = "compression")]
fn wof_value<T: Read + Seek>(
    volume: &Volume,
    fs: &mut T,
    inode: &Inode,
    data: &Attribute,
) -> Result<Option<NtfsWofAttributeValue>> {
    use crate::structured_values::NtfsReparsePoint;
    use crate::structured_values::wof::WofProvider;
    use crate::types::NtfsPosition;

    let Some(point) = inode.value(kind::REPARSE_POINT) else {
        return Ok(None);
    };
    let point = NtfsReparsePoint::from_bytes(point, NtfsPosition::none())?;
    let Some(information) = point.wof_info().transpose()? else {
        return Ok(None);
    };
    let name = super::directory::encode_stream_name(WOF_STREAM)?;
    let Some(stream) = inode.find(kind::DATA, &name) else {
        return Ok(None);
    };
    if information.provider != WofProvider::File {
        return Ok(None);
    }
    let bytes = volume.load_value(fs, stream, u64::from(u32::MAX))?;
    let mode = crate::CompressionRecoveryMode::Strict;
    let value = NtfsWofAttributeValue::new(bytes, data.size(), information.algorithm, mode)?;
    Ok(Some(value))
}
