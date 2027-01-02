use alloc::string::String;
use alloc::vec::Vec;
use core::mem;

use fsmnt_parser_core::memory::try_to_vec;
use nt_string::u16strle::U16StrLe;
use zerocopy::{FromBytes, Immutable, KnownLayout, LittleEndian, U32, U64, Unaligned};

use crate::attribute::NtfsAttributeType;
use crate::attribute::value::NtfsAttributeValue;
use crate::error::{NtfsError, Result};
use crate::file::reference::NtfsFileReference;
use crate::helpers::{read_bytes, read_pod, utf16_to_string, utf16le_units};
use crate::indexes::NtfsIndexEntryKey;
use crate::io::{Read, Seek};
use crate::structured_values::{NtfsFileAttributeFlags, NtfsStructuredValue};
use crate::time::NtfsTime;
use crate::types::NtfsPosition;

/// Size of all [`FileNameHeader`] fields.
const FILE_NAME_HEADER_SIZE: usize = 66;
const FILE_NAME_HEADER_SIZE_U64: u64 = 66;

/// The smallest `FileName` attribute has a name containing just a single character.
const FILE_NAME_MIN_SIZE: usize = FILE_NAME_HEADER_SIZE + mem::size_of::<u16>();
const FILE_NAME_MIN_SIZE_U64: u64 = 68;

/// The "name" stored in the `FileName` attribute has an `u8` length field specifying the number of UTF-16 code points.
/// Hence, the name occupies up to 510 bytes.
#[cfg(feature = "arbitrary")]
const NAME_MAX_SIZE: usize = 255 * mem::size_of::<u16>();

#[derive(Clone, Debug, FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C, packed)]
struct FileNameHeader {
    parent_directory_reference: NtfsFileReference,
    creation_time: NtfsTime,
    modification_time: NtfsTime,
    mft_record_modification_time: NtfsTime,
    access_time: NtfsTime,
    allocated_size: U64<LittleEndian>,
    data_size: U64<LittleEndian>,
    file_attributes: U32<LittleEndian>,
    reparse_point_tag: U32<LittleEndian>,
    name_length: u8,
    namespace: u8,
}

/// Character set constraint of the filename, returned by [`NtfsFileName::namespace`].
///
/// Reference: <https://flatcap.github.io/linux-ntfs/ntfs/concepts/filename_namespace.html>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NtfsFileNamespace {
    /// A POSIX-compatible filename, which is case-sensitive and supports all Unicode
    /// characters except for the forward slash (/) and the NUL character.
    Posix = 0,
    /// A long filename for Windows, which is case-insensitive and supports all Unicode
    /// characters except for " * < > ? \ | / : (and doesn't end with a dot or a space).
    Win32 = 1,
    /// An MS-DOS 8+3 filename (8 uppercase characters with a 3-letter uppercase extension)
    /// that consists entirely of printable ASCII characters (except for " * < > ? \ | / : ; . , + = [ ]).
    Dos = 2,
    /// A Windows filename that also fulfills all requirements of an MS-DOS 8+3 filename (minus the
    /// uppercase requirement), and therefore only got a single $`FILE_NAME` record with this name.
    Win32AndDos = 3,
}

impl NtfsFileNamespace {
    /// Converts an on-disk namespace byte into a known filename namespace.
    ///
    /// Returns `None` for reserved namespace values.
    #[must_use]
    pub fn n(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Posix),
            1 => Some(Self::Win32),
            2 => Some(Self::Dos),
            3 => Some(Self::Win32AndDos),
            _ => None,
        }
    }

    #[cfg(test)]
    const fn on_disk_value(self) -> u8 {
        match self {
            Self::Posix => 0,
            Self::Win32 => 1,
            Self::Dos => 2,
            Self::Win32AndDos => 3,
        }
    }

    /// Returns `true` if this is a "long" name namespace ([`Win32`] or [`Posix`]).
    ///
    /// These are the primary display names for a file. A file with a long name typically
    /// also has a separate [`Dos`] entry for backward compatibility.
    ///
    /// [`Win32`]: NtfsFileNamespace::Win32
    /// [`Posix`]: NtfsFileNamespace::Posix
    /// [`Dos`]: NtfsFileNamespace::Dos
    #[must_use]
    pub fn is_long(&self) -> bool {
        matches!(self, Self::Win32 | Self::Posix)
    }

    /// Returns `true` if this name satisfies DOS 8.3 constraints ([`Dos`] or [`Win32AndDos`]).
    ///
    /// [`Dos`]: NtfsFileNamespace::Dos
    /// [`Win32AndDos`]: NtfsFileNamespace::Win32AndDos
    #[must_use]
    pub fn is_dos_compatible(&self) -> bool {
        matches!(self, Self::Dos | Self::Win32AndDos)
    }

    /// Returns `true` if this is a combined [`Win32AndDos`] entry where the name satisfies
    /// both Win32 and DOS constraints, so only a single `$FILE_NAME` attribute is stored.
    ///
    /// [`Win32AndDos`]: NtfsFileNamespace::Win32AndDos
    #[must_use]
    pub fn is_combined(&self) -> bool {
        matches!(self, Self::Win32AndDos)
    }
}

fn validated_namespace(value: u8) -> NtfsFileNamespace {
    match value {
        0 => NtfsFileNamespace::Posix,
        1 => NtfsFileNamespace::Win32,
        2 => NtfsFileNamespace::Dos,
        3 => NtfsFileNamespace::Win32AndDos,
        _ => unreachable!("file-name constructors validate the namespace byte"),
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for NtfsFileNamespace {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let variants = [
            NtfsFileNamespace::Posix,
            NtfsFileNamespace::Win32,
            NtfsFileNamespace::Dos,
            NtfsFileNamespace::Win32AndDos,
        ];
        let index: usize = u.arbitrary()?;
        Ok(variants[index % variants.len()])
    }
}

/// Structure of a $`FILE_NAME` attribute.
///
/// NTFS creates a $`FILE_NAME` attribute for every hard link.
/// Its valuable information is the actual file name and whether this file represents a directory.
/// Apart from that, it duplicates several fields of $`STANDARD_INFORMATION`, but these are only updated when the file name changes.
/// You usually want to use the corresponding fields from [`NtfsStandardInformation`] instead.
///
/// A $`FILE_NAME` attribute can be resident or non-resident.
///
/// Reference: <https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html>
///
/// Spec reference: MS-FSCC Section 2.4.7 (`FileBasicInformation`) for timestamps; Section 2.1.5 (Pathname) for name formats.
///
/// [`NtfsStandardInformation`]: crate::structured_values::NtfsStandardInformation
#[derive(Clone, Debug)]
pub struct NtfsFileName {
    header: FileNameHeader,
    name: Vec<u8>,
}

impl NtfsFileName {
    fn new<T>(r: &mut T, position: NtfsPosition, value_length: u64) -> Result<Self>
    where
        T: Read,
    {
        if value_length < FILE_NAME_MIN_SIZE_U64 {
            return Err(NtfsError::InvalidStructuredValueSize {
                position,
                ty: NtfsAttributeType::FileName,
                expected: FILE_NAME_MIN_SIZE_U64,
                actual: value_length,
            });
        }

        let header = read_pod::<T, FileNameHeader, FILE_NAME_HEADER_SIZE>(r)?;

        let mut file_name = Self {
            header,
            name: Vec::new(),
        };
        file_name.validate_name_length(value_length, position)?;
        file_name.validate_namespace(position)?;
        file_name.name = read_bytes(r, file_name.name_length())?;

        Ok(file_name)
    }

    /// Returns the last access time stored in this $`FILE_NAME` record.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// Check [`NtfsStandardInformation::access_time`] for a last access time that is always up to date.
    ///
    /// [`NtfsStandardInformation::access_time`]: crate::structured_values::NtfsStandardInformation::access_time
    #[must_use]
    pub fn access_time(&self) -> NtfsTime {
        self.header.access_time
    }

    /// Returns the allocated size of the file data, in bytes.
    /// "Data" refers to the unnamed $DATA attribute only.
    /// Other $DATA attributes are not considered.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// If you need an always up-to-date allocated size, use [`NtfsFile::data`] to get the unnamed $DATA attribute,
    /// fetch the corresponding [`NtfsAttribute`], and use [`NtfsAttribute::value`] to fetch the corresponding
    /// [`NtfsAttributeValue`].
    /// For non-resident attribute values, you now need to walk through each Data Run and sum up the return values of
    /// [`NtfsDataRun::allocated_size`].
    /// For resident attribute values, the length equals the allocated size.
    ///
    /// [`NtfsAttribute`]: crate::NtfsAttribute
    /// [`NtfsAttribute::value`]: crate::NtfsAttribute::value
    /// [`NtfsDataRun::allocated_size`]: crate::attribute::value::NtfsDataRun::allocated_size
    /// [`NtfsFile::data`]: crate::NtfsFile::data
    #[must_use]
    pub fn allocated_size(&self) -> u64 {
        self.header.allocated_size.get()
    }

    /// Returns the creation time stored in this $`FILE_NAME` record.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// Check [`NtfsStandardInformation::creation_time`] for a creation time that is always up to date.
    ///
    /// [`NtfsStandardInformation::creation_time`]: crate::structured_values::NtfsStandardInformation::creation_time
    #[must_use]
    pub fn creation_time(&self) -> NtfsTime {
        self.header.creation_time
    }

    /// Returns the size actually used by the file data, in bytes.
    ///
    /// "Data" refers to the unnamed $DATA attribute only.
    /// Other $DATA attributes are not considered.
    ///
    /// This is less or equal than [`NtfsFileName::allocated_size`].
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// If you need an always up-to-date size, use [`NtfsFile::data`] to get the unnamed $DATA attribute,
    /// fetch the corresponding [`NtfsAttribute`], and use [`NtfsAttribute::value`] to fetch the corresponding
    /// [`NtfsAttributeValue`].
    /// Then query [`NtfsAttributeValue::len`].
    ///
    /// [`NtfsAttribute`]: crate::attribute::NtfsAttribute
    /// [`NtfsAttribute::value`]: crate::attribute::NtfsAttribute::value
    /// [`NtfsFile::data`]: crate::file::NtfsFile::data
    #[must_use]
    pub fn data_size(&self) -> u64 {
        self.header.data_size.get()
    }

    /// Returns flags that a user can set for a file (Read-Only, Hidden, System, Archive, etc.).
    /// Commonly called "File Attributes" in Windows Explorer.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// Check [`NtfsStandardInformation::file_attributes`] for file attributes that are always up to date.
    ///
    /// [`NtfsStandardInformation::file_attributes`]: crate::structured_values::NtfsStandardInformation::file_attributes
    #[must_use]
    pub fn file_attributes(&self) -> NtfsFileAttributeFlags {
        NtfsFileAttributeFlags::from_bits_truncate(self.header.file_attributes.get())
    }

    /// Returns whether this file is a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.file_attributes()
            .contains(NtfsFileAttributeFlags::IS_DIRECTORY)
    }

    /// Returns the MFT record modification time stored in this $`FILE_NAME` record.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// Check [`NtfsStandardInformation::mft_record_modification_time`] for an MFT record modification time that is always up to date.
    ///
    /// [`NtfsStandardInformation::mft_record_modification_time`]: crate::structured_values::NtfsStandardInformation::mft_record_modification_time
    #[must_use]
    pub fn mft_record_modification_time(&self) -> NtfsTime {
        self.header.mft_record_modification_time
    }

    /// Returns the modification time stored in this $`FILE_NAME` record.
    ///
    /// **Note that NTFS only updates it when the file name is changed!**
    /// Check [`NtfsStandardInformation::modification_time`] for a modification time that is always up to date.
    ///
    /// [`NtfsStandardInformation::modification_time`]: crate::structured_values::NtfsStandardInformation::modification_time
    #[must_use]
    pub fn modification_time(&self) -> NtfsTime {
        self.header.modification_time
    }

    /// Gets the file name and returns it wrapped in a [`U16StrLe`].
    #[must_use]
    pub fn name(&self) -> U16StrLe<'_> {
        U16StrLe(&self.name)
    }

    /// Returns the file name length, in bytes.
    ///
    /// A file name has a maximum length of 255 UTF-16 code points (510 bytes).
    #[must_use]
    pub fn name_length(&self) -> usize {
        usize::from(self.header.name_length) * mem::size_of::<u16>()
    }

    /// Returns the [`NtfsFileNamespace`] of this file name.
    #[must_use]
    pub fn namespace(&self) -> NtfsFileNamespace {
        validated_namespace(self.header.namespace)
    }

    /// Returns an [`NtfsFileReference`] for the directory where this file is located.
    #[must_use]
    pub fn parent_directory_reference(&self) -> NtfsFileReference {
        self.header.parent_directory_reference
    }

    /// Returns the reparse point tag if this file is a reparse point.
    ///
    /// Returns 0 if this file is not a reparse point.
    /// Check [`NtfsFileAttributeFlags::REPARSE_POINT`] in [`file_attributes`](Self::file_attributes)
    /// to determine if this file is a reparse point.
    #[must_use]
    pub fn reparse_point_tag(&self) -> u32 {
        self.header.reparse_point_tag.get()
    }

    /// Copies the file name to new memory.
    pub(crate) fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            header: self.header.clone(),
            name: try_to_vec(&self.name)?,
        })
    }

    /// Converts the name to a string. U+FFFD replaces each damaged code unit.
    ///
    /// # Errors
    ///
    /// Returns an error if the allocation fails.
    pub fn try_name(&self) -> Result<String> {
        utf16_to_string(utf16le_units(&self.name))
    }

    fn validate_name_length(&self, data_size: u64, position: NtfsPosition) -> Result<()> {
        let total_size =
            u64::try_from(FILE_NAME_HEADER_SIZE + self.name_length()).unwrap_or(u64::MAX);

        if total_size > data_size {
            return Err(NtfsError::InvalidStructuredValueSize {
                position,
                ty: NtfsAttributeType::FileName,
                expected: data_size,
                actual: total_size,
            });
        }

        Ok(())
    }

    fn validate_namespace(&self, position: NtfsPosition) -> Result<()> {
        if NtfsFileNamespace::n(self.header.namespace).is_none() {
            return Err(NtfsError::UnsupportedFileNamespace {
                position,
                actual: self.header.namespace,
            });
        }

        Ok(())
    }
}

impl_structured_value_via_new!(NtfsFileName, NtfsAttributeType::FileName);

#[cfg(test)]
impl NtfsFileName {
    /// Test-only constructor that reads from a byte slice.
    pub(crate) fn from_bytes_for_test(data: &[u8]) -> Self {
        let position = NtfsPosition::none();
        let mut cursor: &[u8] = data;
        Self::new(
            &mut cursor,
            position,
            u64::try_from(data.len()).expect("test file-name data length fits u64"),
        )
        .expect("test FN construction failed")
    }
}

/// Zero-copy borrowed view of a `$FILE_NAME` attribute key.
///
/// Unlike [`NtfsFileName`] (which copies the 66-byte header and up to
/// 510 name bytes), this type borrows directly from the index entry
/// slice. It exposes the subset of accessors needed by the B-tree
/// finder and traversal code.
///
/// Both types exist because they serve different lifetime needs:
///
/// - **`NtfsFileNameRef<'a>`** — hot-path reads where the value is
///   used within the lifetime of the index entry slice (finder
///   comparisons, traversal name extraction).
/// - **[`NtfsFileName`]** — storage beyond the entry lifetime
///   ([`NtfsFileNamePair`](crate::NtfsFileNamePair), slack recovery
///   results, returned from [`NtfsFile::name`](crate::NtfsFile::name)).
#[derive(Debug)]
pub struct NtfsFileNameRef<'a> {
    header: &'a FileNameHeader,
    name: &'a [u8],
}

impl<'a> NtfsFileNameRef<'a> {
    /// Constructs a borrowed file name view from a raw byte slice.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixed header or name is truncated, or if the
    /// namespace byte is unsupported.
    pub fn from_slice(slice: &'a [u8], position: NtfsPosition) -> Result<Self> {
        let slice_length = u64::try_from(slice.len()).unwrap_or(u64::MAX);
        if slice.len() < FILE_NAME_MIN_SIZE {
            return Err(NtfsError::InvalidStructuredValueSize {
                position,
                ty: NtfsAttributeType::FileName,
                expected: FILE_NAME_MIN_SIZE_U64,
                actual: slice_length,
            });
        }

        let (header, remainder) = FileNameHeader::ref_from_prefix(slice).map_err(|_| {
            NtfsError::InvalidStructuredValueSize {
                position,
                ty: NtfsAttributeType::FileName,
                expected: FILE_NAME_HEADER_SIZE_U64,
                actual: slice_length,
            }
        })?;

        // Validate namespace (must be 0-3).
        if NtfsFileNamespace::n(header.namespace).is_none() {
            return Err(NtfsError::UnsupportedFileNamespace {
                position,
                actual: header.namespace,
            });
        }

        let name_len = usize::from(header.name_length) * mem::size_of::<u16>();
        if name_len < mem::size_of::<u16>() || name_len > remainder.len() {
            return Err(NtfsError::InvalidStructuredValueSize {
                position,
                ty: NtfsAttributeType::FileName,
                expected: u64::try_from(FILE_NAME_HEADER_SIZE + name_len).unwrap_or(u64::MAX),
                actual: slice_length,
            });
        }

        let name = &remainder[..name_len];
        Ok(Self { header, name })
    }

    /// Gets the file name and returns it wrapped in a [`U16StrLe`].
    #[must_use]
    pub fn name(&self) -> U16StrLe<'a> {
        U16StrLe(self.name)
    }

    /// Returns the file name length, in bytes.
    #[must_use]
    pub fn name_length(&self) -> usize {
        usize::from(self.header.name_length) * mem::size_of::<u16>()
    }

    /// Returns the [`NtfsFileNamespace`] of this file name.
    #[must_use]
    pub fn namespace(&self) -> NtfsFileNamespace {
        validated_namespace(self.header.namespace)
    }

    /// Returns whether this file is a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.file_attributes()
            .contains(NtfsFileAttributeFlags::IS_DIRECTORY)
    }

    /// Returns flags that a user can set for a file.
    #[must_use]
    pub fn file_attributes(&self) -> NtfsFileAttributeFlags {
        NtfsFileAttributeFlags::from_bits_truncate(self.header.file_attributes.get())
    }

    /// Returns an [`NtfsFileReference`] for the parent directory.
    #[must_use]
    pub fn parent_directory_reference(&self) -> NtfsFileReference {
        self.header.parent_directory_reference
    }

    /// Converts the name to a string. U+FFFD replaces each damaged code unit.
    ///
    /// # Errors
    ///
    /// Returns an error if the allocation fails.
    pub fn try_name(&self) -> Result<String> {
        utf16_to_string(utf16le_units(self.name))
    }

    /// Returns the last access time.
    #[must_use]
    pub fn access_time(&self) -> NtfsTime {
        self.header.access_time
    }

    /// Returns the allocated size of the file data, in bytes, as the last
    /// update of the index has it.
    #[must_use]
    pub fn allocated_size(&self) -> u64 {
        self.header.allocated_size.get()
    }

    /// Returns the creation time.
    #[must_use]
    pub fn creation_time(&self) -> NtfsTime {
        self.header.creation_time
    }

    /// Returns the size of the file data, in bytes, as the last update of the
    /// index has it.
    #[must_use]
    pub fn data_size(&self) -> u64 {
        self.header.data_size.get()
    }

    /// Returns the last time of a change to the file record.
    #[must_use]
    pub fn mft_record_modification_time(&self) -> NtfsTime {
        self.header.mft_record_modification_time
    }

    /// Returns the last time of a change to the file data.
    #[must_use]
    pub fn modification_time(&self) -> NtfsTime {
        self.header.modification_time
    }

    /// Returns the reparse point tag, which has a meaning only with
    /// [`NtfsFileAttributeFlags::REPARSE_POINT`].
    #[must_use]
    pub fn reparse_point_tag(&self) -> u32 {
        self.header.reparse_point_tag.get()
    }

    /// Returns the raw UTF-16LE name bytes.
    #[must_use]
    pub fn name_bytes(&self) -> &'a [u8] {
        self.name
    }
}

// `NtfsFileName` is special in the regard that the Index Entry key has the same structure as the structured value.
impl NtfsIndexEntryKey for NtfsFileName {
    type Ref<'a> = NtfsFileNameRef<'a>;

    fn key_from_slice(slice: &[u8], position: NtfsPosition) -> Result<Self> {
        let value_length = u64::try_from(slice.len()).unwrap_or(u64::MAX);

        let mut cursor: &[u8] = slice;
        Self::new(&mut cursor, position, value_length)
    }

    fn key_ref_from_slice(slice: &[u8], position: NtfsPosition) -> Result<NtfsFileNameRef<'_>> {
        NtfsFileNameRef::from_slice(slice, position)
    }
}

#[cfg(feature = "arbitrary")]
mod arbitrary_impl;

#[cfg(test)]
mod tests;
