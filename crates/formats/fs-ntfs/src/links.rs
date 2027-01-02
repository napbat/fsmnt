use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use crate::attribute::NtfsAttributeType;
use crate::error::Result;
use crate::file::reference::NtfsFileReference;
use crate::file::{KnownNtfsFileRecordNumber, NtfsFile};
use crate::io::{Progress, Read, Seek};
use crate::ntfs::Ntfs;
use crate::structured_values::{NtfsFileNameRef, NtfsFileNamespace, NtfsStandardInformation};
use crate::types::NtfsPosition;

/// A name of a file or directory, from [`Ntfs::for_each_link`].
#[derive(Debug)]
pub struct NtfsLink<'l> {
    reference: NtfsFileReference,
    name: NtfsFileNameRef<'l>,
    info: Option<&'l NtfsStandardInformation>,
    is_directory: bool,
    is_first: bool,
    size: u64,
    allocated_size: u64,
}

impl<'l> NtfsLink<'l> {
    /// Returns a reference to the file. The content of a directory has it as
    /// its [parent](NtfsFileNameRef::parent_directory_reference).
    #[must_use]
    pub fn reference(&self) -> NtfsFileReference {
        self.reference
    }

    /// Returns the name, which also tells the directory that holds it.
    #[must_use]
    pub fn name(&self) -> &NtfsFileNameRef<'l> {
        &self.name
    }

    /// Returns the times and the attributes, or `None` if they are damaged.
    #[must_use]
    pub fn info(&self) -> Option<&'l NtfsStandardInformation> {
        self.info
    }

    /// Returns whether the file is a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.is_directory
    }

    /// Returns whether this is the first name of the file. The other names are
    /// hard links to the same content.
    #[must_use]
    pub fn is_first(&self) -> bool {
        self.is_first
    }

    /// Returns the length of the unnamed `$DATA` attribute, in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the length of all clusters of the file, in bytes.
    ///
    /// It includes the alternate data streams and the index of a directory. It
    /// does not include the file record, so it is zero for a small file whose
    /// content is in the record. It is also zero for the system file
    /// `$BadClus`, which has the length of the volume but no content.
    #[must_use]
    pub fn allocated_size(&self) -> u64 {
        self.allocated_size
    }
}

/// What the records of one file tell about it.
#[derive(Default)]
struct Parts {
    /// The first record of the file, and whether it is a directory.
    base: Option<(NtfsFileReference, bool)>,
    info: Option<NtfsStandardInformation>,
    /// The values of the `$FILE_NAME` attributes, and the end of each one.
    names: Vec<u8>,
    name_ends: Vec<usize>,
    size: Option<u64>,
    allocated_size: u64,
    /// Whether the file has more records than the first one.
    has_attribute_list: bool,
}

impl Parts {
    /// Forgets the file, but keeps the buffers.
    fn clear(&mut self) {
        let mut names = core::mem::take(&mut self.names);
        let mut name_ends = core::mem::take(&mut self.name_ends);
        names.clear();
        name_ends.clear();
        *self = Self {
            names,
            name_ends,
            ..Self::default()
        };
    }

    /// Adds the attributes of one record, and skips the damaged ones.
    fn add(&mut self, record: &NtfsFile<'_>) -> Result<()> {
        for attribute in record.attributes_raw().flatten() {
            // Damaged sizes must not overflow the sum.
            self.allocated_size = self
                .allocated_size
                .saturating_add(attribute.allocated_size());
            match attribute.ty() {
                Ok(NtfsAttributeType::StandardInformation) => {
                    self.info = attribute.resident_structured_value().ok();
                }
                Ok(NtfsAttributeType::AttributeList) => self.has_attribute_list = true,
                Ok(NtfsAttributeType::FileName) if attribute.is_resident() => {
                    if let Ok(value) = attribute.resident_value()
                        && NtfsFileNameRef::from_slice(value.data(), record.position()).is_ok()
                    {
                        self.names.try_reserve(value.data().len())?;
                        self.names.extend_from_slice(value.data());
                        try_push(&mut self.name_ends, self.names.len())?;
                    }
                }
                Ok(NtfsAttributeType::Data)
                    if attribute.name_length() == 0 && attribute.is_first_extent() =>
                {
                    self.size = Some(attribute.value_length());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Adds the parts of a later record of the same file.
    fn append(&mut self, other: &Self) -> Result<()> {
        self.base = self.base.or(other.base);
        if other.info.is_some() {
            self.info.clone_from(&other.info);
        }
        let start = self.names.len();
        self.names.try_reserve(other.names.len())?;
        self.names.extend_from_slice(&other.names);
        self.name_ends.try_reserve(other.name_ends.len())?;
        self.name_ends
            .extend(other.name_ends.iter().map(|end| start + end));
        self.size = other.size.or(self.size);
        self.allocated_size = self.allocated_size.saturating_add(other.allocated_size);
        Ok(())
    }

    /// Calls `visit` with each name, if the first record is known.
    fn visit(&self, names: Names, visit: &mut impl FnMut(&NtfsLink<'_>)) {
        let Some((reference, is_directory)) = self.base else {
            return;
        };
        let links = || {
            let starts = core::iter::once(0).chain(self.name_ends.iter().copied());
            starts.zip(&self.name_ends).filter_map(|(start, end)| {
                // `add` checked the value, and an error only needs the position.
                NtfsFileNameRef::from_slice(&self.names[start..*end], NtfsPosition::none()).ok()
            })
        };
        let only_long = names == Names::WithoutShortDuplicates
            && links().any(|name| name.namespace() != NtfsFileNamespace::Dos);
        let is_bad_clusters =
            reference.file_record_number() == KnownNtfsFileRecordNumber::BadClus.as_u64();
        let visible =
            links().filter(|name| !only_long || name.namespace() != NtfsFileNamespace::Dos);
        for (index, name) in visible.enumerate() {
            visit(&NtfsLink {
                reference,
                name,
                info: self.info.as_ref(),
                is_directory,
                is_first: index == 0,
                size: self.size.unwrap_or_default(),
                allocated_size: if is_bad_clusters {
                    0
                } else {
                    self.allocated_size
                },
            });
        }
    }
}

/// The names that a scan visits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Names {
    /// All names, also the short name of a file that has a long name.
    All,
    /// No short name of a file that also has a long name.
    WithoutShortDuplicates,
}

/// The record number and the sequence number of a file, and the place of a
/// record in the scan.
type SplitKey = (u64, u16, usize);

fn key(file: NtfsFileReference, place: usize) -> SplitKey {
    (file.file_record_number(), file.sequence_number(), place)
}

/// Scans the Master File Table for names, see [`Ntfs::for_each_link`].
///
/// The records of a file with many attributes are not next to each other. To
/// read them when the first one comes would need a random read for each. But
/// they are all in the table, so the scan collects them on its way.
pub(crate) fn scan<T: Read + Seek>(
    ntfs: &Ntfs,
    fs: &mut T,
    names: Names,
    progress: &mut dyn Progress,
    mut visit: impl FnMut(&NtfsLink<'_>),
) -> Result<u64> {
    let mut single = Parts::default();
    // The records of the files with more than one record. The key has the
    // sequence number, so an old record does not become a part of a new file.
    let mut split: Vec<(SplitKey, Parts)> = Vec::new();

    let unreadable = ntfs
        .mft_entries(fs)?
        .for_each_in_use(ntfs, fs, progress, |record| {
            if let Some(base) = record.base_record_reference() {
                let mut parts = Parts::default();
                parts.add(record)?;
                let key = key(base, split.len());
                return Ok(try_push(&mut split, (key, parts))?);
            }
            let reference = NtfsFileReference::from_parts(
                record.file_record_number(),
                record.sequence_number(),
            );
            single.clear();
            single.base = Some((reference, record.is_directory()));
            single.add(record)?;
            if single.has_attribute_list {
                let parts = core::mem::take(&mut single);
                let key = key(reference, split.len());
                try_push(&mut split, (key, parts))?;
            } else {
                single.visit(names, &mut visit);
            }
            Ok(())
        })?;

    split.sort_unstable_by_key(|(key, _)| *key);
    let mut split = split.into_iter().peekable();
    while let Some(((record, sequence, _), mut parts)) = split.next() {
        while let Some((_, next)) =
            split.next_if(|((other, number, _), _)| (*other, *number) == (record, sequence))
        {
            parts.append(&next)?;
        }
        parts.visit(names, &mut visit);
    }
    Ok(unreadable)
}

impl Ntfs {
    /// Calls `visit` with each name of each file in use.
    ///
    /// The names come from one sequential scan of the Master File Table. This
    /// is much faster than a walk through the index of each directory, and it
    /// does not need an intact index. A file can come before its directory.
    ///
    /// The system files of NTFS are included. The short name of a file that
    /// also has a long name is not.
    ///
    /// `progress` gets the number of records that are done, and all records. It
    /// returns `false` to cancel.
    ///
    /// Returns the number of records that are damaged or that could not be
    /// read.
    ///
    /// # Errors
    ///
    /// Returns an error if the Master File Table cannot be found, or if
    /// `progress` cancels.
    pub fn for_each_link<T: Read + Seek>(
        &self,
        fs: &mut T,
        progress: &mut dyn Progress,
        visit: impl FnMut(&NtfsLink<'_>),
    ) -> Result<u64> {
        scan(self, fs, Names::WithoutShortDuplicates, progress, visit)
    }
}

#[cfg(test)]
mod tests;
