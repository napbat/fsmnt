use alloc::collections::BTreeSet;
use core::iter::FusedIterator;
use core::ops::Range;
use core::{fmt, mem};

use crate::io::{Read, Seek};
use bitflags::bitflags;
use core::mem::offset_of;
use nt_string::u16strle::U16StrLe;

#[cfg(feature = "compression")]
use crate::attribute::value::NtfsCompressedNonResidentAttributeValue;
use crate::attribute::value::{
    NtfsAttributeListNonResidentAttributeValue, NtfsAttributeValue, NtfsNonResidentAttributeValue,
    NtfsResidentAttributeValue,
};
use crate::error::{NtfsError, Result};
use crate::file::NtfsFile;
use crate::structured_values::{
    NtfsAttributeList, NtfsAttributeListEntries, NtfsStructuredValue,
    NtfsStructuredValueFromResidentAttributeValue,
};
use crate::types::{NtfsPosition, Vcn};

/// Size of all [`NtfsAttributeHeader`] fields.
const ATTRIBUTE_HEADER_SIZE: usize = 16;

/// Largest compression unit that the reader accepts, in bytes.
///
/// NTFS compresses units of 16 clusters, with clusters of at most 4 KiB. The
/// limit leaves room for unusual volumes, but not for a hostile exponent.
#[cfg(feature = "compression")]
const MAX_COMPRESSION_UNIT_SIZE: u64 = 1024 * 1024;

/// Minimum size of an [`NtfsResidentAttributeHeader`] (generic header + resident-specific fields).
const RESIDENT_ATTRIBUTE_MIN_SIZE: usize = mem::size_of::<NtfsResidentAttributeHeader>();

/// Minimum size of an [`NtfsNonResidentAttributeHeader`] (generic header + non-resident-specific fields).
const NON_RESIDENT_ATTRIBUTE_MIN_SIZE: usize = mem::size_of::<NtfsNonResidentAttributeHeader>();

fn validated_bytes<const N: usize>(data: &[u8], start: usize) -> [u8; N] {
    data.get(start..)
        .and_then(|bytes| bytes.first_chunk())
        .copied()
        .expect("attribute construction validates every fixed-width header field")
}

fn validated_usize(value: u32) -> usize {
    usize::try_from(value).expect("u32 NTFS structure sizes fit usize on supported targets")
}

/// On-disk structure of the generic header of an NTFS Attribute.
#[repr(C, packed)]
struct NtfsAttributeHeader {
    /// Type of the attribute, known types are in [`NtfsAttributeType`].
    ty: u32,
    /// Length of the resident part of this attribute, in bytes.
    length: u32,
    /// 0 if this attribute has a resident value, 1 if this attribute has a non-resident value.
    is_non_resident: u8,
    /// Length of the name, in UTF-16 code points (every code point is 2 bytes).
    name_length: u8,
    /// Offset to the beginning of the name, in bytes from the beginning of this header.
    name_offset: u16,
    /// Flags of the attribute, known flags are in [`NtfsAttributeFlags`].
    flags: u16,
    /// Identifier of this attribute that is unique within the [`NtfsFile`].
    instance: u16,
}

bitflags! {
    /// Flags returned by [`NtfsAttribute::flags`].
    #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct NtfsAttributeFlags: u16 {
        /// The attribute value is compressed.
        const COMPRESSED = 0x0001;
        /// The attribute value is encrypted.
        const ENCRYPTED = 0x4000;
        /// The attribute value is stored sparsely.
        const SPARSE = 0x8000;
    }
}

impl fmt::Display for NtfsAttributeFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for NtfsAttributeFlags {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bits: u16 = u.arbitrary()?;
        Ok(Self::from_bits_truncate(bits))
    }
}

/// On-disk structure of the extra header of an NTFS Attribute that has a resident value.
#[repr(C, packed)]
struct NtfsResidentAttributeHeader {
    attribute_header: NtfsAttributeHeader,
    /// Length of the value, in bytes.
    value_length: u32,
    /// Offset to the beginning of the value, in bytes from the beginning of the [`NtfsAttributeHeader`].
    value_offset: u16,
    /// 1 if this attribute (with resident value) is referenced in an index.
    indexed_flag: u8,
}

/// On-disk structure of the extra header of an NTFS Attribute that has a non-resident value.
#[repr(C, packed)]
struct NtfsNonResidentAttributeHeader {
    attribute_header: NtfsAttributeHeader,
    /// Lower boundary of Virtual Cluster Numbers (VCNs) referenced by this attribute.
    /// This becomes relevant when file data is split over multiple attributes.
    /// Otherwise, it's zero.
    lowest_vcn: Vcn,
    /// Upper boundary of Virtual Cluster Numbers (VCNs) referenced by this attribute.
    /// This becomes relevant when file data is split over multiple attributes.
    /// Otherwise, it's zero (or even -1 for zero-length files according to NTFS-3G).
    highest_vcn: Vcn,
    /// Offset to the beginning of the value data runs.
    data_runs_offset: u16,
    /// Binary exponent denoting the number of clusters in a compression unit.
    /// A typical value is 4, meaning that 2^4 = 16 clusters are part of a compression unit.
    /// A value of zero means no compression (but that should better be determined via
    /// [`NtfsAttributeFlags`]).
    compression_unit_exponent: u8,
    reserved: [u8; 5],
    /// Allocated space for the attribute value, in bytes. This is always a multiple of the cluster size.
    /// For compressed files, this is always a multiple of the compression unit size.
    allocated_size: u64,
    /// Size of the attribute value, in bytes.
    /// This can be larger than `allocated_size` if the value is compressed or stored sparsely.
    data_size: u64,
    /// Size of the initialized part of the attribute value, in bytes.
    /// This is usually the same as `data_size`.
    initialized_size: u64,
}

mod kind;
pub(crate) mod value;

pub use kind::NtfsAttributeType;

/// A single NTFS Attribute of an [`NtfsFile`].
///
/// Not to be confused with [`NtfsFileAttributeFlags`].
///
/// This structure is returned by the [`NtfsAttributesRaw`] iterator as well as [`NtfsAttributeItem::to_attribute`].
///
/// Reference: <https://flatcap.github.io/linux-ntfs/ntfs/concepts/attribute_header.html>
///
/// [`NtfsFileAttributeFlags`]: crate::structured_values::NtfsFileAttributeFlags
#[derive(Clone, Debug)]
pub struct NtfsAttribute<'n, 'f> {
    file: &'f NtfsFile<'n>,
    offset: usize,
    /// Has a value if this attribute's value may be split over multiple attributes.
    /// The connected attributes can be iterated using the encapsulated iterator.
    list_entries: Option<&'f NtfsAttributeListEntries<'n, 'f>>,
}

impl<'n, 'f> NtfsAttribute<'n, 'f> {
    pub(crate) fn new(
        file: &'f NtfsFile<'n>,
        offset: usize,
        list_entries: Option<&'f NtfsAttributeListEntries<'n, 'f>>,
    ) -> Result<Self> {
        let attribute = Self {
            file,
            offset,
            list_entries,
        };
        attribute.validate_attribute_length()?;

        Ok(attribute)
    }

    /// Returns the length of this NTFS Attribute, in bytes.
    ///
    /// This denotes the length of the attribute structure on disk.
    /// Apart from various headers, this structure also includes the name and,
    /// for resident attributes, the actual value.
    #[must_use]
    pub fn attribute_length(&self) -> u32 {
        let start = self.offset + offset_of!(NtfsAttributeHeader, length);
        u32::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    pub(crate) fn ensure_ty(&self, expected: NtfsAttributeType) -> Result<()> {
        let ty = self.ty()?;
        if ty != expected {
            return Err(NtfsError::AttributeOfDifferentType {
                position: self.position(),
                expected,
                actual: ty,
            });
        }

        Ok(())
    }

    /// Returns flags set for this attribute as specified by [`NtfsAttributeFlags`].
    #[must_use]
    pub fn flags(&self) -> NtfsAttributeFlags {
        let start = self.offset + offset_of!(NtfsAttributeHeader, flags);
        NtfsAttributeFlags::from_bits_truncate(u16::from_le_bytes(validated_bytes(
            self.file.record_data(),
            start,
        )))
    }

    /// Returns the identifier of this attribute that is unique within the [`NtfsFile`].
    #[must_use]
    pub fn instance(&self) -> u16 {
        let start = self.offset + offset_of!(NtfsAttributeHeader, instance);
        u16::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    /// Returns `true` if this is a resident attribute, i.e. one where its value
    /// is part of the attribute structure.
    #[must_use]
    pub fn is_resident(&self) -> bool {
        let start = self.offset + offset_of!(NtfsAttributeHeader, is_non_resident);
        let is_non_resident = self.file.record_data()[start];
        is_non_resident == 0
    }

    /// Gets the name of this NTFS Attribute (if any) and returns it wrapped in a [`U16StrLe`].
    ///
    /// Note that most NTFS attributes have no name and are distinguished by their types.
    /// Use [`NtfsAttribute::ty`] to get the attribute type.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn name(&self) -> Result<U16StrLe<'f>> {
        if self.name_offset() == 0 || self.name_length() == 0 {
            return Ok(U16StrLe(&[]));
        }

        self.validate_name_sizes()?;

        let start = self.offset + usize::from(self.name_offset());
        let end = start + self.name_length();
        let string = U16StrLe(&self.file.record_data()[start..end]);

        Ok(string)
    }

    fn name_offset(&self) -> u16 {
        let start = self.offset + offset_of!(NtfsAttributeHeader, name_offset);
        u16::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    /// Returns the length of the name of this NTFS Attribute, in bytes.
    ///
    /// An attribute name has a maximum length of 255 UTF-16 code points (510 bytes).
    /// It is always part of the attribute itself and hence also of the length
    /// returned by [`NtfsAttribute::attribute_length`].
    #[must_use]
    pub fn name_length(&self) -> usize {
        let start = self.offset + offset_of!(NtfsAttributeHeader, name_length);
        let name_length_in_characters = self.file.record_data()[start];
        usize::from(name_length_in_characters) * mem::size_of::<u16>()
    }

    pub(crate) fn non_resident_value(&self) -> Result<NtfsNonResidentAttributeValue<'n, 'f>> {
        let (data, position) = self.non_resident_value_data_and_position()?;
        let data_size = self.non_resident_value_data_size();
        let initialized_size = self.non_resident_value_initialized_size().min(data_size);

        NtfsNonResidentAttributeValue::new(
            self.file.ntfs(),
            data,
            position,
            data_size,
            initialized_size,
        )
    }

    pub(crate) fn non_resident_value_data_and_position(&self) -> Result<(&'f [u8], NtfsPosition)> {
        if self.is_resident() {
            return Err(NtfsError::UnexpectedResidentAttribute {
                position: self.position(),
            });
        }
        let start = self.offset + usize::from(self.non_resident_value_data_runs_offset());
        let end = self.offset + validated_usize(self.attribute_length());
        let position = self.file.position() + start;
        let data = &self.file.record_data().get(start..end).ok_or(
            NtfsError::InvalidNonResidentValueDataRange {
                position,
                range: start..end,
                size: self.file.record_data().len(),
            },
        )?;
        Ok((data, position))
    }

    fn non_resident_value_data_size(&self) -> u64 {
        debug_assert!(!self.is_resident());
        let start = self.offset + offset_of!(NtfsNonResidentAttributeHeader, data_size);
        u64::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    fn non_resident_value_initialized_size(&self) -> u64 {
        debug_assert!(!self.is_resident());
        let start = self.offset + offset_of!(NtfsNonResidentAttributeHeader, initialized_size);
        u64::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    fn non_resident_value_data_runs_offset(&self) -> u16 {
        debug_assert!(!self.is_resident());
        let start = self.offset + offset_of!(NtfsNonResidentAttributeHeader, data_runs_offset);
        u16::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the absolute position of this NTFS Attribute within the filesystem, in bytes.
    #[must_use]
    pub fn position(&self) -> NtfsPosition {
        self.file.position() + self.offset
    }

    /// Attempts to parse the value data as the given resident structured value type and returns that.
    ///
    /// This is a fast path for attributes that are always resident.
    /// It doesn't need a reference to the filesystem reader.
    ///
    /// This function first checks that the attribute is of the required type for that structured value
    /// and if it's a resident attribute.
    /// It returns with an error if that is not the case.
    /// It also returns an error for any parsing problem.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn resident_structured_value<S>(&self) -> Result<S>
    where
        S: NtfsStructuredValueFromResidentAttributeValue<'n, 'f>,
    {
        self.ensure_ty(S::TY)?;

        if !self.is_resident() {
            return Err(NtfsError::UnexpectedNonResidentAttribute {
                position: self.position(),
            });
        }

        let resident_value = self.resident_value()?;
        S::from_resident_attribute_value(resident_value)
    }

    pub(crate) fn resident_value(&self) -> Result<NtfsResidentAttributeValue<'f>> {
        debug_assert!(self.is_resident());
        self.validate_resident_value_sizes()?;

        let start = self.offset + usize::from(self.resident_value_offset());
        let end = start + validated_usize(self.resident_value_length());
        let data = &self.file.record_data()[start..end];

        Ok(NtfsResidentAttributeValue::new(data, self.position()))
    }

    fn resident_value_length(&self) -> u32 {
        debug_assert!(self.is_resident());
        let start = self.offset + offset_of!(NtfsResidentAttributeHeader, value_length);
        u32::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    fn resident_value_offset(&self) -> u16 {
        debug_assert!(self.is_resident());
        let start = self.offset + offset_of!(NtfsResidentAttributeHeader, value_offset);
        u16::from_le_bytes(validated_bytes(self.file.record_data(), start))
    }

    /// Attempts to parse the value data as the given structured value type and returns that.
    ///
    /// This function first checks that the attribute is of the required type for that structured value.
    /// It returns with an error if that is not the case.
    /// It also returns an error for any parsing problem.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn structured_value<T, S>(&self, fs: &mut T) -> Result<S>
    where
        T: Read + Seek,
        S: NtfsStructuredValue<'n, 'f>,
    {
        self.ensure_ty(S::TY)?;
        let value = self.value(fs)?;
        S::from_attribute_value(fs, value)
    }

    /// Returns the type of this NTFS Attribute, or [`NtfsError::UnsupportedAttributeType`]
    /// if it's an unknown type.
    // mutants::skip: `offset_of!(NtfsAttributeHeader, ty)` is 0 (ty is the
    // first field), so `self.offset + 0` and `self.offset - 0` are
    // identical for all inputs — the `+`->`-` mutant here is provably
    // equivalent and cannot be killed by any test.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    #[cfg_attr(test, mutants::skip)]
    pub fn ty(&self) -> Result<NtfsAttributeType> {
        let start = self.offset + offset_of!(NtfsAttributeHeader, ty);
        let ty = u32::from_le_bytes(validated_bytes(self.file.record_data(), start));

        NtfsAttributeType::n(ty).ok_or(NtfsError::UnsupportedAttributeType {
            position: self.position(),
            actual: ty,
        })
    }

    fn validate_attribute_length(&self) -> Result<()> {
        let start = self.offset;
        let end = self.file.record_data().len();
        let remaining_length = (start..end).len();

        if remaining_length < ATTRIBUTE_HEADER_SIZE {
            return Err(NtfsError::InvalidAttributeLength {
                position: self.position(),
                expected: ATTRIBUTE_HEADER_SIZE,
                actual: remaining_length,
            });
        }

        let attribute_length = validated_usize(self.attribute_length());
        if attribute_length < ATTRIBUTE_HEADER_SIZE {
            return Err(NtfsError::InvalidAttributeLength {
                position: self.position(),
                expected: ATTRIBUTE_HEADER_SIZE,
                actual: attribute_length,
            });
        }

        if attribute_length > remaining_length {
            return Err(NtfsError::InvalidAttributeLength {
                position: self.position(),
                expected: attribute_length,
                actual: remaining_length,
            });
        }

        // Validate that the attribute is large enough for its type-specific header.
        let min_size = if self.is_resident() {
            RESIDENT_ATTRIBUTE_MIN_SIZE
        } else {
            NON_RESIDENT_ATTRIBUTE_MIN_SIZE
        };

        if attribute_length < min_size {
            return Err(NtfsError::InvalidAttributeLength {
                position: self.position(),
                expected: min_size,
                actual: attribute_length,
            });
        }

        Ok(())
    }

    fn validate_name_sizes(&self) -> Result<()> {
        let start = self.name_offset();
        if u32::from(start) >= self.attribute_length() {
            return Err(NtfsError::InvalidAttributeNameOffset {
                position: self.position(),
                expected: start,
                actual: self.attribute_length(),
            });
        }

        let end = usize::from(start) + self.name_length();
        if end > validated_usize(self.attribute_length()) {
            return Err(NtfsError::InvalidAttributeNameLength {
                position: self.position(),
                expected: end,
                actual: self.attribute_length(),
            });
        }

        Ok(())
    }

    fn validate_resident_value_sizes(&self) -> Result<()> {
        debug_assert!(self.is_resident());

        let position = self.position();
        let attribute_length = self.attribute_length();

        let start = self.resident_value_offset();
        if u32::from(start) > attribute_length {
            return Err(NtfsError::InvalidResidentAttributeValueOffset {
                position,
                expected: start,
                actual: attribute_length,
            });
        }

        let length = self.resident_value_length();

        let end = u32::from(start).checked_add(length).ok_or(
            NtfsError::InvalidResidentAttributeValueLength {
                position,
                length,
                offset: start,
                actual: attribute_length,
            },
        )?;
        if end > attribute_length {
            return Err(NtfsError::InvalidResidentAttributeValueLength {
                position,
                length,
                offset: start,
                actual: attribute_length,
            });
        }

        Ok(())
    }

    /// Returns an [`NtfsAttributeValue`] structure to read the value of this NTFS Attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn value<T>(&self, fs: &mut T) -> Result<NtfsAttributeValue<'n, 'f>>
    where
        T: Read + Seek,
    {
        if let Some(list_entries) = self.list_entries {
            // The first attribute reports the entire data size for all connected attributes
            // (remaining ones are set to zero).
            // Fortunately, we are the first attribute :)
            let data_size = self.non_resident_value_data_size();
            let initialized_size = self.non_resident_value_initialized_size().min(data_size);

            let value = NtfsAttributeListNonResidentAttributeValue::new(
                self.file.ntfs(),
                fs,
                list_entries.clone(),
                self.instance(),
                self.ty()?,
                data_size,
                initialized_size,
            )?;
            if self.is_compressed() {
                #[cfg(feature = "compression")]
                {
                    let compression_unit_size = self.checked_compression_unit_size()?;
                    return Ok(NtfsAttributeValue::CompressedNonResident(
                        NtfsCompressedNonResidentAttributeValue::from_attribute_list(
                            &value,
                            fs,
                            compression_unit_size,
                            data_size,
                            initialized_size,
                        )?,
                    ));
                }
                #[cfg(not(feature = "compression"))]
                return Err(NtfsError::CompressedAttributeNotSupported);
            }
            Ok(NtfsAttributeValue::AttributeListNonResident(value))
        } else if self.is_resident() {
            let value = self.resident_value()?;
            Ok(NtfsAttributeValue::Resident(value))
        } else {
            let value = self.non_resident_value()?;
            if self.is_compressed() {
                #[cfg(feature = "compression")]
                {
                    let compression_unit_size = self.checked_compression_unit_size()?;
                    let data_size = self.non_resident_value_data_size();
                    let initialized_size =
                        self.non_resident_value_initialized_size().min(data_size);
                    return Ok(NtfsAttributeValue::CompressedNonResident(
                        NtfsCompressedNonResidentAttributeValue::new(
                            &value,
                            compression_unit_size,
                            data_size,
                            initialized_size,
                        )?,
                    ));
                }
                #[cfg(not(feature = "compression"))]
                return Err(NtfsError::CompressedAttributeNotSupported);
            }
            Ok(NtfsAttributeValue::NonResident(value))
        }
    }

    /// Returns the length of the value data of this NTFS Attribute, in bytes.
    #[must_use]
    pub fn value_length(&self) -> u64 {
        if self.is_resident() {
            u64::from(self.resident_value_length())
        } else {
            self.non_resident_value_data_size()
        }
    }

    /// Returns the length of the clusters of the whole value, in bytes.
    ///
    /// Returns zero for a resident attribute, because its value is in the file
    /// record. If the value has more than one attribute, the first one has the
    /// length, and the others return zero.
    #[must_use]
    pub fn allocated_size(&self) -> u64 {
        if self.is_resident() || !self.is_first_extent() {
            return 0;
        }
        // For a compressed or sparse value, the field after the header has the
        // length without the holes.
        let end = size_of::<NtfsNonResidentAttributeHeader>();
        let has_holes = self
            .flags()
            .intersects(NtfsAttributeFlags::COMPRESSED | NtfsAttributeFlags::SPARSE);
        let field = if has_holes
            && usize::from(self.non_resident_value_data_runs_offset()) >= end + size_of::<u64>()
        {
            end
        } else {
            offset_of!(NtfsNonResidentAttributeHeader, allocated_size)
        };
        u64::from_le_bytes(validated_bytes(
            self.file.record_data(),
            self.offset + field,
        ))
    }

    /// Returns whether the value starts in this attribute.
    pub(crate) fn is_first_extent(&self) -> bool {
        let start = self.offset + offset_of!(NtfsNonResidentAttributeHeader, lowest_vcn);
        self.is_resident() || validated_bytes::<8>(self.file.record_data(), start) == [0; 8]
    }

    /// Returns `true` if this attribute's value is compressed.
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        self.flags().contains(NtfsAttributeFlags::COMPRESSED)
    }

    /// Returns the compression unit exponent for non-resident attributes.
    ///
    /// Returns `None` for resident attributes (which cannot be compressed).
    /// A typical value is 4, meaning 2^4 = 16 clusters per compression unit.
    #[must_use]
    pub fn compression_unit_exponent(&self) -> Option<u8> {
        if self.is_resident() {
            return None;
        }

        let start =
            self.offset + offset_of!(NtfsNonResidentAttributeHeader, compression_unit_exponent);
        let exponent = self.file.record_data()[start];
        if exponent > 0 { Some(exponent) } else { None }
    }

    /// Returns the compression unit size of a compressed attribute.
    ///
    /// Each reader allocates two buffers of this size.
    #[cfg(feature = "compression")]
    fn checked_compression_unit_size(&self) -> Result<u64> {
        self.compression_unit_size(self.file.ntfs())
            .filter(|&size| size <= MAX_COMPRESSION_UNIT_SIZE)
            .ok_or_else(|| NtfsError::DecompressionError {
                message: alloc::format!(
                    "compressed attribute at {} has an invalid compression-unit exponent",
                    self.position()
                ),
            })
    }

    /// Returns the compression unit size in bytes, if compression is enabled.
    ///
    /// This is calculated as `2^exponent × cluster_size`.
    /// Returns `None` for resident attributes or if compression is disabled.
    #[must_use]
    pub fn compression_unit_size(&self, ntfs: &crate::ntfs::Ntfs) -> Option<u64> {
        self.compression_unit_exponent()
            .and_then(|exponent| 1_u64.checked_shl(u32::from(exponent)))
            .and_then(|clusters| clusters.checked_mul(u64::from(ntfs.cluster_size())))
    }
}

/// Iterator over
///   all attributes of an [`NtfsFile`],
///   returning an [`NtfsAttributeItem`] for each entry.
///
/// This iterator is returned from the [`NtfsFile::attributes`] function.
/// It provides a flattened "data-centric" view of the attributes and abstracts away the filesystem details
/// to deal with many or large attributes (Attribute Lists and connected attributes).
///
/// Check [`NtfsAttributesRaw`] if you want to iterate over the plain attributes on the filesystem.
/// See [`NtfsAttributesAttached`] for an iterator that implements [`Iterator`] and [`FusedIterator`].
#[derive(Clone, Debug)]
pub struct NtfsAttributes<'n, 'f> {
    raw_iter: NtfsAttributesRaw<'n, 'f>,
    list_entries: Option<NtfsAttributeListEntries<'n, 'f>>,
    list_skip_info: Option<(u16, NtfsAttributeType)>,
    /// Tracks (MFT record number, attribute instance) pairs visited during attribute
    /// list processing to detect circular references. A single extension record can
    /// legitimately hold multiple attributes with different instances, so tracking
    /// record number alone would produce false positives.
    visited_entries: Option<BTreeSet<(u64, u16)>>,
}

impl<'n, 'f> NtfsAttributes<'n, 'f> {
    pub(crate) fn new(file: &'f NtfsFile<'n>) -> Self {
        Self {
            raw_iter: NtfsAttributesRaw::new(file),
            list_entries: None,
            list_skip_info: None,
            visited_entries: None,
        }
    }

    /// Returns a variant of this iterator that implements [`Iterator`] and [`FusedIterator`]
    /// by mutably borrowing the filesystem reader.
    pub fn attach<'a, T>(self, fs: &'a mut T) -> NtfsAttributesAttached<'n, 'f, 'a, T>
    where
        T: Read + Seek,
    {
        NtfsAttributesAttached::new(fs, self)
    }

    /// See [`Iterator::next`].
    pub fn next<T>(&mut self, fs: &mut T) -> Option<Result<NtfsAttributeItem<'n, 'f>>>
    where
        T: Read + Seek,
    {
        loop {
            if let Some(attribute_list_entries) = &mut self.list_entries {
                loop {
                    // If the next Attribute List entry turns out to be a non-resident attribute, that attribute's
                    // value may be split over multiple (adjacent) attributes.
                    // To view this value as a single one, we need an `AttributeListConnectedEntries` iterator
                    // and that iterator needs `NtfsAttributeListEntries` where the next call to `next` yields
                    // the first connected attribute.
                    // Therefore, we need to clone `attribute_list_entries` before every call.
                    let attribute_list_entries_clone = attribute_list_entries.clone();

                    let entry = match attribute_list_entries.next(fs) {
                        Some(Ok(entry)) => entry,
                        Some(Err(e)) => return Some(Err(e)),
                        None => break,
                    };
                    let entry_instance = entry.instance();
                    let entry_record_number = entry.base_file_reference().file_record_number();
                    let entry_ty = iter_try!(entry.ty());

                    // Ignore all Attribute List entries that just repeat attributes of the raw iterator.
                    if entry_record_number == self.raw_iter.file.file_record_number() {
                        continue;
                    }

                    // Ignore all Attribute List entries that are connected attributes of a previous one.
                    if let Some((skip_instance, skip_ty)) = self.list_skip_info
                        && entry_instance == skip_instance
                        && entry_ty == skip_ty
                    {
                        continue;
                    }

                    // We found an attribute that we want to return.
                    self.list_skip_info = None;

                    // Check for circular references: ensure this (record, instance)
                    // pair hasn't been visited before. We track both because a single
                    // extension record can legitimately hold multiple attributes with
                    // different instance numbers.
                    let visited = self.visited_entries.get_or_insert_with(BTreeSet::new);
                    if !visited.insert((entry_record_number, entry_instance)) {
                        return Some(Err(NtfsError::CircularAttributeList {
                            position: entry.position(),
                            record_number: entry_record_number,
                        }));
                    }

                    let ntfs = self.raw_iter.file.ntfs();
                    let entry_file = iter_try!(entry.to_file(ntfs, fs));
                    let entry_attribute = iter_try!(entry.to_attribute(&entry_file));
                    let attribute_offset = entry_attribute.offset();

                    let mut list_entries = None;
                    if !entry_attribute.is_resident() {
                        list_entries = Some(attribute_list_entries_clone);
                        self.list_skip_info = Some((entry_instance, entry_ty));
                    }

                    let item = NtfsAttributeItem {
                        attribute_file: self.raw_iter.file,
                        attribute_value_file: Some(entry_file),
                        attribute_offset,
                        list_entries,
                    };
                    return Some(Ok(item));
                }
            }

            let attribute = iter_try!(self.raw_iter.next()?);
            if let Ok(NtfsAttributeType::AttributeList) = attribute.ty() {
                let attribute_list =
                    iter_try!(attribute.structured_value::<T, NtfsAttributeList<'_, '_>>(fs));
                self.list_entries = Some(attribute_list.entries());
            } else {
                let item = NtfsAttributeItem {
                    attribute_file: self.raw_iter.file,
                    attribute_value_file: None,
                    attribute_offset: attribute.offset(),
                    list_entries: None,
                };
                return Some(Ok(item));
            }
        }
    }
}

impl<'n, 'f> fsmnt_parser_core::iter::FsTryIteratorType for NtfsAttributes<'n, 'f> {
    type Error = NtfsError;
    type Item<'a> = NtfsAttributeItem<'n, 'f>;
}

impl<'n, 'f, R: Read + Seek> fsmnt_parser_core::iter::FsTryIterator<R> for NtfsAttributes<'n, 'f> {
    fn try_next(&mut self, r: &mut R) -> Result<Option<NtfsAttributeItem<'n, 'f>>> {
        self.next(r).transpose()
    }
}

/// Iterator over
///   all attributes of an [`NtfsFile`],
///   returning an [`NtfsAttributeItem`] for each entry,
///   implementing [`Iterator`] and [`FusedIterator`].
///
/// This iterator is returned from the [`NtfsAttributes::attach`] function.
/// Conceptually the same as [`NtfsAttributes`], but mutably borrows the filesystem
/// to implement aforementioned traits.
#[derive(Debug)]
pub struct NtfsAttributesAttached<'n, 'f, 'a, T: Read + Seek> {
    fs: &'a mut T,
    attributes: NtfsAttributes<'n, 'f>,
}

impl<'n, 'f, 'a, T> NtfsAttributesAttached<'n, 'f, 'a, T>
where
    T: Read + Seek,
{
    fn new(fs: &'a mut T, attributes: NtfsAttributes<'n, 'f>) -> Self {
        Self { fs, attributes }
    }

    /// Consumes this iterator and returns the inner [`NtfsAttributes`].
    #[must_use]
    pub fn detach(self) -> NtfsAttributes<'n, 'f> {
        self.attributes
    }
}

impl<'n, 'f, T> Iterator for NtfsAttributesAttached<'n, 'f, '_, T>
where
    T: Read + Seek,
{
    type Item = Result<NtfsAttributeItem<'n, 'f>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.attributes.next(self.fs)
    }
}

impl<T> FusedIterator for NtfsAttributesAttached<'_, '_, '_, T> where T: Read + Seek {}

/// Item returned by the [`NtfsAttributes`] iterator.
///
/// [`NtfsAttributes`] provides a flattened view over the attributes by traversing Attribute Lists.
/// Attribute Lists may contain entries with references to other [`NtfsFile`]s.
/// Therefore, the attribute's information may either be stored in the original [`NtfsFile`] or in another
/// [`NtfsFile`] that has been read just for this attribute.
///
/// [`NtfsAttributeItem`] abstracts over both cases by providing a reference to the original [`NtfsFile`],
/// and optionally holding another [`NtfsFile`] if the attribute is actually stored there.
#[derive(Clone, Debug)]
pub struct NtfsAttributeItem<'n, 'f> {
    attribute_file: &'f NtfsFile<'n>,
    attribute_value_file: Option<NtfsFile<'n>>,
    attribute_offset: usize,
    list_entries: Option<NtfsAttributeListEntries<'n, 'f>>,
}

impl<'n> NtfsAttributeItem<'n, '_> {
    /// Returns the actual [`NtfsAttribute`] structure for this NTFS Attribute.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn to_attribute<'i>(&'i self) -> Result<NtfsAttribute<'n, 'i>> {
        if let Some(file) = &self.attribute_value_file {
            NtfsAttribute::new(file, self.attribute_offset, self.list_entries.as_ref())
        } else {
            NtfsAttribute::new(
                self.attribute_file,
                self.attribute_offset,
                self.list_entries.as_ref(),
            )
        }
    }
}

/// Iterator over
///   all top-level attributes of an [`NtfsFile`],
///   returning an [`NtfsAttribute`] for each entry,
///   implementing [`Iterator`] and [`FusedIterator`].
///
/// This iterator is returned from the [`NtfsFile::attributes_raw`] function.
/// Contrary to [`NtfsAttributes`], it does not traverse $`ATTRIBUTE_LIST` attributes and returns them
/// as raw [`NtfsAttribute`]s.
/// Check that structure if you want an iterator providing a flattened "data-centric" view over
/// the attributes by traversing Attribute Lists automatically.
#[derive(Clone, Debug)]
pub struct NtfsAttributesRaw<'n, 'f> {
    file: &'f NtfsFile<'n>,
    items_range: Range<usize>,
}

impl<'n, 'f> NtfsAttributesRaw<'n, 'f> {
    pub(crate) fn new(file: &'f NtfsFile<'n>) -> Self {
        let start = usize::from(file.first_attribute_offset());
        let end = validated_usize(file.data_size());
        let items_range = start..end;

        Self { file, items_range }
    }
}

impl<'n, 'f> Iterator for NtfsAttributesRaw<'n, 'f> {
    type Item = Result<NtfsAttribute<'n, 'f>>;

    fn next(&mut self) -> Option<Self::Item> {
        // This may be an entire attribute or just the 4-byte end marker.
        // Check if this marks the end of the attribute list.
        let start = self.items_range.start;
        let end = start + mem::size_of::<u32>();
        let ty_slice = self.file.record_data().get(start..end)?;

        let ty = u32::from_le_bytes(validated_bytes(ty_slice, 0));
        if ty == NtfsAttributeType::End.as_u32() {
            return None;
        }

        // It's a real attribute.
        let attribute = match NtfsAttribute::new(self.file, self.items_range.start, None) {
            Ok(attribute) => attribute,
            Err(e) => {
                // The length of a malformed attribute does not lead to the next one.
                // End the iteration, so that a caller that skips errors also ends.
                self.items_range.start = self.file.record_data().len();
                return Some(Err(e));
            }
        };
        self.items_range.start += validated_usize(attribute.attribute_length());

        Some(Ok(attribute))
    }
}

impl FusedIterator for NtfsAttributesRaw<'_, '_> {}

#[cfg(test)]
mod tests;
