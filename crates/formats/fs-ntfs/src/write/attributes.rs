//! Changes the times, the attributes, the security and the streams of a file, and the
//! label of the volume.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_push, try_to_vec};

use super::NtfsWriter;
use super::attribute::{Attribute, kind};
use super::bytes::put;
use super::content::Content;
use super::directory::{encode_stream_name, file_attributes, touch};
use super::inode::Inode;
use super::open::{Node, NtfsHandle, NtfsTarget, Place};
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::helpers::{utf16_to_string, utf16le_units};
use crate::io::{Read, Seek, Write};
use crate::structured_values::NtfsFileAttributeFlags as Flags;
use crate::time::NtfsTime;
use crate::usn_journal::UsnReason;

/// The attributes that [`NtfsWriter::set_attributes`] changes. `None` and an
/// empty set keep the values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtfsAttributeChange {
    /// New creation time.
    pub created: Option<NtfsTime>,
    /// New time of the last content change.
    pub modified: Option<NtfsTime>,
    /// New time of the last access.
    pub accessed: Option<NtfsTime>,
    /// Attributes to set. Only read-only, hidden, system, archive, temporary,
    /// offline and not-content-indexed can change.
    pub set: Flags,
    /// Attributes to clear, with the same limit.
    pub clear: Flags,
}

impl Default for NtfsAttributeChange {
    fn default() -> Self {
        Self {
            created: None,
            modified: None,
            accessed: None,
            set: Flags::empty(),
            clear: Flags::empty(),
        }
    }
}

/// An alternate data stream of a file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtfsStream {
    /// The name, without the name of the file.
    pub name: String,
    /// The size in bytes.
    pub size: u64,
}

/// The attributes that a program can change.
pub(super) const CHANGEABLE: Flags = Flags::READ_ONLY
    .union(Flags::HIDDEN)
    .union(Flags::SYSTEM)
    .union(Flags::ARCHIVE)
    .union(Flags::TEMPORARY)
    .union(Flags::OFFLINE)
    .union(Flags::NOT_CONTENT_INDEXED);

/// Stores the given times in the standard information.
pub(super) fn put_times(
    information: &mut [u8],
    created: Option<NtfsTime>,
    modified: Option<NtfsTime>,
    accessed: Option<NtfsTime>,
) {
    for (at, time) in [(0, created), (8, modified), (24, accessed)] {
        if let Some(time) = time {
            put(information, at, &time.nt_timestamp().to_le_bytes());
        }
    }
}

impl NtfsWriter {
    /// Changes the attributes of one file, and stores it. `change` returns `false` if it
    /// changed nothing, and so does this.
    pub(super) fn change_file<T: Disk>(
        &self,
        fs: &mut T,
        file: NtfsTarget<'_>,
        reason: UsnReason,
        time: NtfsTime,
        change: impl FnOnce(&mut Volume, &mut T, &mut Inode) -> Result<bool>,
    ) -> Result<bool> {
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let mut inode = self.find_file(volume, fs, file)?;
                if !change(volume, fs, &mut inode)? {
                    return Ok(false);
                }
                touch(&mut inode, time, false);
                volume.log(fs, &mut inode, reason | UsnReason::CLOSE, time)?;
                volume.store_inode(fs, &mut inode)?;
                volume.update_entries(fs, &inode)?;
                Ok(true)
            },
            |_, is_changed| is_changed,
        )
    }

    /// Changes the times and the attributes of a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or a write fails.
    pub fn set_attributes<'t, T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        change: &NtfsAttributeChange,
        time: NtfsTime,
    ) -> Result<()> {
        let time = time.nt_timestamp();
        let file = file.into();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let mut inode = self.find_file(volume, fs, file)?;
                let old = file_attributes(&inode);
                touch(&mut inode, time, false);
                let damaged = inode.damaged("it has no standard information");
                let information = inode.value_mut(kind::STANDARD_INFORMATION, &[]);
                let information = information
                    .filter(|value| value.len() >= 48)
                    .ok_or(damaged)?;
                put_times(
                    information,
                    change.created,
                    change.modified,
                    change.accessed,
                );
                let flags = old.difference(change.clear & CHANGEABLE) | (change.set & CHANGEABLE);
                // This flag is only for a file without another one.
                let flags = flags.difference(Flags::NORMAL);
                put(information, 32, &flags.bits().to_le_bytes());
                let reason = UsnReason::BASIC_INFO_CHANGE | UsnReason::CLOSE;
                volume.log(fs, &mut inode, reason, time)?;
                volume.store_inode(fs, &mut inode)?;
                volume.update_entries(fs, &inode)?;
                Ok(inode.reference())
            },
            |_, reference| {
                // The time of an earlier write must not replace the one of the program.
                if change.modified.is_some() {
                    self.files.for_each(|node| {
                        if node.place() == Place::Linked(reference) {
                            node.forget_time();
                        }
                    });
                }
            },
        )
    }

    /// Gives a file the parts that a self-relative security descriptor has. The other parts
    /// stay as they are.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::InvalidSecurityDescriptor`] if the bytes are no descriptor, and
    /// another error if the file does not exist or a write fails.
    pub fn set_security_descriptor<'t, T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        descriptor: &[u8],
        time: NtfsTime,
    ) -> Result<()> {
        let file = file.into();
        let reason = UsnReason::SECURITY_CHANGE;
        self.change_file(fs, file, reason, time, |volume, fs, inode| {
            volume.change_security(fs, inode, descriptor).map(|()| true)
        })
        .map(drop)
    }

    /// Changes the label of the volume. An empty text removes it.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::InvalidName`] for a label with more than 32 code units or with a
    /// zero, and another error if a write fails.
    pub fn set_label<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        label: &str,
        time: NtfsTime,
    ) -> Result<()> {
        /// The limit of Windows. The format has space for more.
        const MAX_LABEL: usize = 32;
        const VOLUME_RECORD: u64 = 3;

        if label.contains('\0') || label.encode_utf16().count() > MAX_LABEL {
            return Err(NtfsError::InvalidName);
        }
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                let mut inode = volume.load_inode(fs, VOLUME_RECORD)?;
                let mut value = Vec::new();
                value.try_reserve_exact(2 * MAX_LABEL)?;
                value.extend(label.encode_utf16().flat_map(u16::to_le_bytes));
                volume.remove_attribute(&mut inode, kind::VOLUME_NAME, &[])?;
                let name = Attribute::resident(kind::VOLUME_NAME, Vec::new(), value);
                volume.add_attribute(&mut inode, name)?;
                touch(&mut inode, time.nt_timestamp(), false);
                volume.store_inode(fs, &mut inode)
            },
            |_, ()| (),
        )
    }

    /// Creates an empty alternate data stream of a file or directory, and opens
    /// it.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::AlreadyExists`] if the file has the stream, and
    /// another error if the name is invalid or the volume has no space.
    pub fn create_stream<'t, T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        stream: &str,
        time: NtfsTime,
    ) -> Result<NtfsHandle> {
        let file = file.into();
        let name = encode_stream_name(stream)?;
        if name.is_empty() {
            return Err(NtfsError::InvalidName);
        }
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let mut inode = self.find_file(volume, fs, file)?;
                if volume.find_stream(&inode, &name).is_some() {
                    return Err(NtfsError::AlreadyExists);
                }
                let data = Attribute::resident(kind::DATA, try_to_vec(&name)?, Vec::new());
                volume.add_attribute(&mut inode, data)?;
                volume.store_streams(fs, &mut inode, time)?;
                let content = Content::of(volume, fs, &inode, &name)?;
                let node = Node::new(self.locks, inode.reference(), (&name, false), content)?;
                self.files.reserve()?;
                Ok(Shared::try_new(node)?)
            },
            |_, node| self.files.open(node),
        )?
    }

    /// Removes an alternate data stream. Its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::NotFound`] if the file does not have the stream.
    pub fn remove_stream<'t, T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
        stream: &str,
        time: NtfsTime,
    ) -> Result<()> {
        let file = file.into();
        let name = encode_stream_name(stream)?;
        if name.is_empty() {
            return Err(NtfsError::InvalidName);
        }
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let mut inode = self.find_file(volume, fs, file)?;
                let index = volume
                    .find_stream(&inode, &name)
                    .ok_or(NtfsError::NotFound)?;
                let removed = inode.attributes.remove(index);
                volume.store_streams(fs, &mut inode, time)?;
                let reference = inode.reference();
                let is_open = self.files.is_open(|node| {
                    node.place() == Place::Linked(reference) && node.name == removed.name
                });
                let name = try_to_vec(&removed.name)?;
                let mut detached = Inode::new(inode.number, Vec::new());
                try_push(&mut detached.attributes, removed)?;
                if is_open {
                    metadata.detached.try_reserve(1)?;
                } else {
                    volume.free_attributes(&detached)?;
                }
                Ok((reference, name, is_open.then_some(detached)))
            },
            |metadata, (reference, name, detached)| {
                let place = match detached {
                    Some(inode) => metadata.detach(inode),
                    None => Place::Closed,
                };
                self.files.for_each(|node| {
                    if node.place() == Place::Linked(reference) && node.name == name {
                        node.set_place(place);
                    }
                });
            },
        )
    }

    /// Returns the alternate data streams of a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn streams<'t, T: Read + Seek>(
        &self,
        fs: &mut T,
        file: impl Into<NtfsTarget<'t>>,
    ) -> Result<Vec<NtfsStream>> {
        let metadata = self.metadata.share();
        let (inode, _) = self.find_target(&metadata.volume, fs, file.into())?;
        let mut streams = Vec::new();
        for data in inode
            .of_kind(kind::DATA)
            .filter(|data| !data.name.is_empty())
        {
            let stream = NtfsStream {
                name: utf16_to_string(utf16le_units(&data.name))?,
                size: data.size(),
            };
            try_push(&mut streams, stream)?;
        }
        Ok(streams)
    }
}

impl Volume {
    /// The index of a stream in the attributes of a file.
    fn find_stream(&self, inode: &Inode, name: &[u8]) -> Option<usize> {
        inode.attributes.iter().position(|attribute| {
            attribute.kind == kind::DATA
                && self
                    .compare_names_without_case(&attribute.name, name)
                    .is_eq()
        })
    }

    /// Stores a file that got or lost a stream.
    fn store_streams<T: Disk>(&mut self, fs: &mut T, inode: &mut Inode, time: u64) -> Result<()> {
        touch(inode, time, false);
        let reason = UsnReason::STREAM_CHANGE | UsnReason::CLOSE;
        self.log(fs, inode, reason, time)?;
        self.store_inode(fs, inode)?;
        self.update_entries(fs, inode)
    }
}
