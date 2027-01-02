//! Extended attributes. The access lists are attributes too.

use fsmnt_vfs::{
    AttributeNames, AttributeWrite, Detail, FileRef, FsError, FsErrorKind, FsResult,
    TargetFilesystem, VolumeFeatures, VolumeInfo,
};
use std::ops::ControlFlow;

use super::Volume;
use crate::volume::read_all;

/// The class that Linux needs for the attributes of a filesystem without classes.
const USER_CLASS: &[u8] = b"user.";

/// How the filesystem names its extended attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Names {
    /// It has none.
    Absent,
    /// A program sees the names of the filesystem.
    Same,
    /// A program sees them with [`USER_CLASS`].
    Classed,
}

impl Names {
    pub(super) fn of(fs: &dyn TargetFilesystem, info: &VolumeInfo) -> Self {
        // A filesystem that tells nothing about itself also answers each of these requests in
        // the same way.
        let is_absent = match info.has(VolumeFeatures::EXTENDED_ATTRIBUTES) {
            Some(has) => !has,
            None => {
                *info == VolumeInfo::default()
                    && fs
                        .list_attributes(FileRef::Path(""), &mut |_| ControlFlow::Break(()))
                        .is_err_and(|error| error.kind() == FsErrorKind::Unsupported)
            }
        };
        if is_absent {
            Self::Absent
        } else if cfg!(target_os = "linux")
            && info.attribute_names == Detail::Known(AttributeNames::Plain)
        {
            Self::Classed
        } else {
            Self::Same
        }
    }

    /// Returns the name in the filesystem, or `None` for one that it cannot have.
    fn stored(self, name: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Absent => None,
            Self::Same => Some(name),
            Self::Classed => name.strip_prefix(USER_CLASS),
        }
    }
}

/// The answer to a request for an attribute.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::fuse) enum Value {
    Size(u64),
    Data(Vec<u8>),
    /// It does not fit in the buffer of the program.
    TooLong,
}

impl Volume {
    /// Return whether the volume has extended attributes at all.
    pub(in crate::fuse) fn has_extended_attributes(&self) -> bool {
        self.attribute_names != Names::Absent
    }

    /// Return the names of the attributes, each with a NUL at its end.
    pub(in crate::fuse) fn attribute_list(&self, ino: u64) -> FsResult<Vec<u8>> {
        let mut names = Vec::new();
        let mut is_memory_short = false;
        self.with_file(ino, |file| {
            self.fs.list_attributes(file, &mut |entry| {
                let class = match self.attribute_names {
                    Names::Classed => USER_CLASS,
                    Names::Absent | Names::Same => &[],
                };
                let length = class.len() + entry.name.len() + 1;
                if names.try_reserve(length).is_err() {
                    is_memory_short = true;
                    return ControlFlow::Break(());
                }
                names.extend_from_slice(class);
                names.extend_from_slice(entry.name);
                names.push(0);
                ControlFlow::Continue(())
            })
        })?;
        if is_memory_short {
            return Err(FsError::OutOfMemory);
        }
        Ok(names)
    }

    /// Return an attribute, or only its size if `limit` is zero. Returns `None` if the file
    /// does not have it.
    pub(in crate::fuse) fn attribute(
        &self,
        ino: u64,
        name: &[u8],
        limit: usize,
    ) -> FsResult<Option<Value>> {
        let Some(name) = self.attribute_names.stored(name) else {
            return Ok(None);
        };
        self.with_file(ino, |file| {
            let Some(size) = self.fs.attribute_size(file, name)? else {
                return Ok(None);
            };
            if limit == 0 {
                return Ok(Some(Value::Size(size)));
            }
            let Some(size) = usize::try_from(size).ok().filter(|size| *size <= limit) else {
                return Ok(Some(Value::TooLong));
            };
            let mut value = Vec::new();
            value
                .try_reserve_exact(size)
                .map_err(|_| FsError::OutOfMemory)?;
            value.resize(size, 0);
            let mut is_there = true;
            let count = read_all(0, &mut value, |offset, rest| {
                let count = self.fs.read_attribute(file, name, offset, rest)?;
                is_there &= count.is_some();
                Ok(count.unwrap_or(0))
            })?;
            value.truncate(count);
            Ok(is_there.then_some(Value::Data(value)))
        })
    }

    /// Store an attribute. Returns `false` if `write` does not permit it.
    pub(in crate::fuse) fn set_attribute(
        &self,
        ino: u64,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        let fs = self.change(ino)?;
        let name = self.attribute_names.stored(name);
        let name = name.ok_or(FsError::Unsupported("store an attribute of this class"))?;
        self.with_file(ino, |file| fs.set_attribute(file, name, value, write))
    }

    /// Remove an attribute. Returns `false` if the file did not have it.
    pub(in crate::fuse) fn remove_attribute(&self, ino: u64, name: &[u8]) -> FsResult<bool> {
        let fs = self.change(ino)?;
        match self.attribute_names.stored(name) {
            Some(name) => self.with_file(ino, |file| fs.remove_attribute(file, name)),
            None => Ok(false),
        }
    }
}
