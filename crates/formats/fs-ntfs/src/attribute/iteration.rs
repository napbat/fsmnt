//! The iterators over the attributes of a file record, with and without its
//! Attribute List.

use alloc::vec::Vec;
use core::iter::FusedIterator;
use core::mem;
use core::ops::Range;

use super::{NtfsAttribute, NtfsAttributeType, validated_bytes, validated_usize};
use crate::error::{NtfsError, Result};
use crate::file::NtfsFile;
use crate::io::{Read, Seek};
use crate::structured_values::{NtfsAttributeList, NtfsAttributeListEntries};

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
    /// The Attribute List from its start, for the attributes of `raw_iter`.
    all_list_entries: Option<NtfsAttributeListEntries<'n, 'f>>,
    /// Tracks (MFT record number, attribute instance) pairs visited during attribute
    /// list processing to detect circular references. A single extension record can
    /// legitimately hold multiple attributes with different instances, so tracking
    /// record number alone would produce false positives.
    visited_entries: Vec<(u64, u16)>,
}

impl<'n, 'f> NtfsAttributes<'n, 'f> {
    pub(crate) fn new(file: &'f NtfsFile<'n>) -> Self {
        Self {
            raw_iter: NtfsAttributesRaw::new(file),
            list_entries: None,
            all_list_entries: None,
            visited_entries: Vec::new(),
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
                    iter_try!(entry.ty());

                    // Ignore all Attribute List entries that just repeat attributes of the raw iterator.
                    if entry_record_number == self.raw_iter.file.file_record_number() {
                        continue;
                    }

                    // Ignore the later extents of an attribute. They are connected attributes of
                    // the first extent, which can also be in the record of the raw iterator.
                    if entry.lowest_vcn().value() != 0 {
                        continue;
                    }

                    // Check for circular references: ensure this (record, instance)
                    // pair hasn't been visited before. We track both because a single
                    // extension record can legitimately hold multiple attributes with
                    // different instance numbers.
                    let visited = (entry_record_number, entry_instance);
                    match self.visited_entries.binary_search(&visited) {
                        Ok(_) => {
                            return Some(Err(NtfsError::CircularAttributeList {
                                position: entry.position(),
                                record_number: entry_record_number,
                            }));
                        }
                        Err(place) => {
                            iter_try!(self.visited_entries.try_reserve(1));
                            self.visited_entries.insert(place, visited);
                        }
                    }

                    let ntfs = self.raw_iter.file.ntfs();
                    let entry_file = iter_try!(entry.to_file(ntfs, fs));
                    let entry_attribute = iter_try!(entry.to_attribute(&entry_file));
                    let attribute_offset = entry_attribute.offset();

                    let mut list_entries = None;
                    if !entry_attribute.is_resident() {
                        list_entries = Some(attribute_list_entries_clone);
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
                self.all_list_entries = Some(attribute_list.entries());
            } else if self.all_list_entries.is_some() && !attribute.is_first_extent() {
                // The first extent of this attribute is in another record.
            } else {
                let list_entries = iter_try!(self.connected_entries(fs, &attribute));
                let item = NtfsAttributeItem {
                    attribute_file: self.raw_iter.file,
                    attribute_value_file: None,
                    attribute_offset: attribute.offset(),
                    list_entries,
                };
                return Some(Ok(item));
            }
        }
    }

    /// Returns the Attribute List from the entry of `attribute`, if other records
    /// have more extents of it.
    fn connected_entries<T>(
        &self,
        fs: &mut T,
        attribute: &NtfsAttribute<'n, 'f>,
    ) -> Result<Option<NtfsAttributeListEntries<'n, 'f>>>
    where
        T: Read + Seek,
    {
        let Some(mut entries) = self
            .all_list_entries
            .clone()
            .filter(|_| !attribute.is_resident())
        else {
            return Ok(None);
        };
        let ty = attribute.ty()?;
        let record_number = self.raw_iter.file.file_record_number();
        loop {
            let start = entries.clone();
            let Some(entry) = entries.next(fs).transpose()? else {
                return Ok(None);
            };
            if entry.base_file_reference().file_record_number() == record_number
                && entry.instance() == attribute.instance()
                && entry.ty()? == ty
            {
                let next = entries.next(fs).transpose()?;
                let has_more = match next {
                    Some(next) => next.is_later_extent_of(ty)?,
                    None => false,
                };
                return Ok(has_more.then_some(start));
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
