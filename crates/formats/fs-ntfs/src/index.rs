pub(crate) mod entry;
pub(crate) mod record;

use core::cmp::Ordering;
use core::marker::PhantomData;

use alloc::vec::Vec;

use fsmnt_parser_core::error::ErrorKind;
use fsmnt_parser_core::iter::{FsTryIterator, FsTryIteratorType};
use fsmnt_parser_core::memory::{try_push, try_zeroed};

use crate::attribute::{NtfsAttributeItem, NtfsAttributeType};
use crate::data_run_map::DataRunMap;
use crate::error::{NtfsError, Result};
use crate::file::reference::NtfsFileReference;
use crate::index::entry::{
    IndexEntryRange, IndexNodeCursor, NtfsDirEntry, NtfsIndexEntry, NtfsIndexEntryFlags,
};
use crate::index::record::{NtfsIndexRecord, validate_index_record_size};
use crate::indexes::{NtfsIndexEntryKey, NtfsIndexEntryType};
use crate::io::{Read, Seek};
use crate::ntfs::Ntfs;
use crate::structured_values::NtfsIndexRoot;
use crate::types::{NtfsPosition, Vcn};

/// Maximum allowed B-tree depth for index traversal.
///
/// Real NTFS B-trees rarely exceed 3-4 levels even for directories with
/// hundreds of thousands of entries. This generous cap prevents stack overflow
/// and unbounded memory growth from crafted recursive B-tree structures.
const MAX_INDEX_DEPTH: usize = 20;

/// Owned data extracted from the `$INDEX_ALLOCATION` attribute at
/// construction time so that `NtfsIndex` does not borrow from
/// `NtfsFile`.
#[derive(Clone, Debug)]
struct IndexAllocationInfo {
    data_run_map: DataRunMap,
    data_position: NtfsPosition,
    total_size: u64,
}

/// Helper structure to iterate over all entries of an index or find a specific one.
///
/// The `E` type parameter of [`NtfsIndexEntryType`] specifies the type of the index entries.
/// The most common one is [`NtfsFileNameIndex`] for file name indexes, commonly known as "directories".
/// Check out [`NtfsFile::directory_index`] to return an [`NtfsIndex`] object for a directory without
/// any hassles.
///
/// [`NtfsFile::directory_index`]: crate::NtfsFile::directory_index
/// [`NtfsFileNameIndex`]: crate::indexes::NtfsFileNameIndex
#[derive(Clone, Debug)]
pub struct NtfsIndex<'n, E>
where
    E: NtfsIndexEntryType,
{
    ntfs: &'n Ntfs,
    index_record_size: u32,
    /// The entries of the Index Root.
    root_data: Vec<u8>,
    /// The place of the first entry in `root_data`.
    root_cursor: IndexNodeCursor<E>,
    index_root_position: NtfsPosition,
    index_allocation: Option<IndexAllocationInfo>,
    entry_type: PhantomData<E>,
}

impl<'n, E> NtfsIndex<'n, E>
where
    E: NtfsIndexEntryType,
{
    /// Creates a new [`NtfsIndex`] object from a previously looked up [`NtfsIndexRoot`] attribute
    /// (contained in an [`NtfsAttributeItem`]) and, in case of a large index, a matching
    /// `$INDEX_ALLOCATION` attribute (also contained in an [`NtfsAttributeItem`]).
    ///
    /// The allocation attribute's data runs are extracted into an owned
    /// `DataRunMap` at construction time so that the index does not
    /// borrow from the [`NtfsFile`].
    ///
    /// If you just want to look up files in a directory, check out [`NtfsFile::directory_index`],
    /// which looks up the correct [`NtfsIndexRoot`] and `$INDEX_ALLOCATION` attributes for you.
    ///
    /// [`NtfsFile`]: crate::NtfsFile
    /// [`NtfsFile::directory_index`]: crate::NtfsFile::directory_index
    ///
    /// # Errors
    ///
    /// Returns an error if the index metadata is malformed or its allocation data cannot be read.
    pub fn new<R: Read + Seek>(
        ntfs: &'n Ntfs,
        index_root_item: &NtfsAttributeItem<'n, '_>,
        index_allocation_item: Option<&NtfsAttributeItem<'n, '_>>,
        fs: &mut R,
    ) -> Result<Self> {
        let index_root_attribute = index_root_item.to_attribute()?;
        index_root_attribute.ensure_ty(NtfsAttributeType::IndexRoot)?;
        let index_root = index_root_attribute.resident_structured_value::<NtfsIndexRoot<'_>>()?;
        let index_record_size = index_root.index_record_size();
        validate_index_record_size(index_record_size, index_root.position())?;

        let index_allocation = if let Some(item) = index_allocation_item {
            let attribute = item.to_attribute()?;
            attribute.ensure_ty(NtfsAttributeType::IndexAllocation)?;

            let value = attribute.value(fs)?;
            let data_position = value.data_position();
            let total_size = value.len();
            let data_run_map = value.data_run_map(fs)?;

            Some(IndexAllocationInfo {
                data_run_map,
                data_position,
                total_size,
            })
        } else if index_root.is_large_index() {
            return Err(NtfsError::MissingIndexAllocation {
                position: index_root.position(),
            });
        } else {
            None
        };

        let (root_data, root_cursor) = index_root.to_parts()?;
        let index_root_position = index_root.position();

        Ok(Self {
            ntfs,
            index_record_size,
            root_data,
            root_cursor,
            index_root_position,
            index_allocation,
            entry_type: PhantomData,
        })
    }

    pub(crate) fn ntfs(&self) -> &'n Ntfs {
        self.ntfs
    }

    /// Returns an [`NtfsIndexEntries`] iterator to perform an in-order traversal of this index.
    ///
    /// The returned iterator borrows from this index via `'i`.
    /// For an owning variant, see [`into_entries`](Self::into_entries).
    #[must_use]
    pub fn entries<'i>(&'i self) -> NtfsIndexEntries<'n, 'i, E> {
        NtfsIndexEntries::new(self)
    }

    /// Does the same as [`entries`](Self::entries), but begins with the first entry for which
    /// `is_after` returns `true`. This function must return `true` for all entries after that
    /// one. The walk to it reads one node for each level.
    ///
    /// # Errors
    ///
    /// Returns an error if the index is malformed or cannot be read.
    pub fn entries_from<'i, T: Read + Seek>(
        &'i self,
        fs: &mut T,
        is_after: impl for<'k> Fn(&<E::KeyType as NtfsIndexEntryKey>::Ref<'k>) -> bool,
    ) -> Result<NtfsIndexEntries<'n, 'i, E>> {
        let mut entries = NtfsIndexEntries::new(self);
        entries.walk.skip(self, fs, is_after)?;
        Ok(entries)
    }

    /// Consumes this index and returns an [`NtfsOwnedIndexEntries`]
    /// iterator that owns the index data.
    ///
    /// Unlike [`entries`](Self::entries) (which borrows the index), this
    /// method moves the index into the iterator, eliminating the `'i`
    /// lifetime.  This is useful when the iterator must outlive the
    /// scope that created the index (e.g. streaming directory traversal).
    #[must_use]
    pub fn into_entries(self) -> NtfsOwnedIndexEntries<'n, E> {
        NtfsOwnedIndexEntries::new(self)
    }

    /// Returns an [`NtfsDirEntries`] iterator that prepends synthetic `.` and `..`
    /// entries before the real index entries.
    ///
    /// NTFS does not store `.`/`..` on disk; this method synthesizes them from the
    /// provided file references.
    ///
    /// # Arguments
    ///
    /// * `dir_ref` - File reference for this directory (used as the `.` entry).
    /// * `parent_ref` - File reference for the parent directory (used as the `..` entry).
    ///   For the root directory, this should point to itself.
    #[must_use]
    pub fn entries_with_dots<'i>(
        &'i self,
        dir_ref: NtfsFileReference,
        parent_ref: NtfsFileReference,
    ) -> NtfsDirEntries<'n, 'i, E> {
        NtfsDirEntries::new(self, dir_ref, parent_ref)
    }

    /// Returns an [`NtfsIndexFinder`] structure to efficiently find an entry in this index.
    #[must_use]
    pub fn finder<'i>(&'i self) -> NtfsIndexFinder<'n, 'i, E> {
        NtfsIndexFinder::new(self)
    }

    /// Reads the subnode index record at the given VCN from the index
    /// allocation into `buffer`, and returns a cursor over its entries.
    ///
    /// The allocation of `buffer` is used again. Its content is not valid after
    /// an error.
    fn read_subnode<T: Read + Seek>(
        &self,
        fs: &mut T,
        vcn: Vcn,
        buffer: &mut Vec<u8>,
    ) -> Result<IndexNodeCursor<E>> {
        let alloc = self
            .index_allocation
            .as_ref()
            .ok_or(NtfsError::MissingIndexAllocation {
                position: self.index_root_position,
            })?;

        let vcn_byte_offset = u64::try_from(vcn.index_offset(self.ntfs, self.index_record_size)?)
            .map_err(|_| NtfsError::VcnOutOfBoundsInIndexAllocation {
            position: alloc.data_position,
            vcn,
        })?;
        if vcn_byte_offset >= alloc.total_size {
            return Err(NtfsError::VcnOutOfBoundsInIndexAllocation {
                position: alloc.data_position,
                vcn,
            });
        }

        let index_record_size =
            usize::try_from(self.index_record_size).map_err(|_| ErrorKind::InvalidInput)?;
        let mut data = core::mem::take(buffer);
        if data.len() != index_record_size {
            data = try_zeroed(index_record_size)?;
        }
        let position = alloc.data_run_map.read_at(fs, vcn_byte_offset, &mut data)?;

        let record = NtfsIndexRecord::from_raw_data(data, position)?;

        if record.vcn() != vcn {
            return Err(NtfsError::VcnMismatchInIndexAllocation {
                position: alloc.data_position,
                expected: vcn,
                actual: record.vcn(),
            });
        }

        let (data, cursor) = record.into_parts();
        *buffer = data;
        Ok(cursor)
    }
}

/// The state of an in-order walk through the B-tree of an index.
///
/// The walk begins in the Index Root, whose bytes the [`NtfsIndex`] has. Each
/// node below it has a level of its own.
#[derive(Clone, Debug)]
struct TreeWalk<E>
where
    E: NtfsIndexEntryType,
{
    root: IndexNodeCursor<E>,
    levels: Vec<TreeLevel<E>>,
    /// The memory of a node that the walk left, for the next one.
    spare: Vec<u8>,
}

/// A node below the Index Root.
#[derive(Clone, Debug)]
struct TreeLevel<E>
where
    E: NtfsIndexEntryType,
{
    data: Vec<u8>,
    cursor: IndexNodeCursor<E>,
    /// The entry of the level above that comes after this node.
    following: Option<IndexEntryRange<E>>,
}

impl<E> TreeWalk<E>
where
    E: NtfsIndexEntryType,
{
    fn new(index: &NtfsIndex<'_, E>) -> Self {
        Self {
            root: index.root_cursor.clone(),
            levels: Vec::new(),
            spare: Vec::new(),
        }
    }

    /// Moves a walk that did not begin to the first entry for which `is_after` is true.
    fn skip<T: Read + Seek>(
        &mut self,
        index: &NtfsIndex<'_, E>,
        fs: &mut T,
        is_after: impl for<'k> Fn(&<E::KeyType as NtfsIndexEntryKey>::Ref<'k>) -> bool,
    ) -> Result<()> {
        loop {
            let (cursor, data) = match self.levels.last_mut() {
                Some(level) => (&mut level.cursor, &level.data),
                None => (&mut self.root, &index.root_data),
            };
            let before = cursor.clone();
            let Some(entry_range) = cursor.next(data) else {
                return Ok(());
            };
            let entry_range = entry_range?;
            let entry = entry_range.to_entry(data)?;
            let key = entry.key_ref().transpose()?;
            // The entries below this one come before it, so the walk skips them too.
            if key.as_ref().is_some_and(|key| !is_after(key)) {
                continue;
            }
            let has_key = key.is_some();
            drop(key);
            let Some(subnode) = entry.subnode_vcn().transpose()? else {
                *cursor = before;
                return Ok(());
            };
            self.enter(index, fs, subnode, has_key.then_some(entry_range))?;
        }
    }

    /// Goes to the first entry of a node below the current one. `following` comes after it.
    fn enter<T: Read + Seek>(
        &mut self,
        index: &NtfsIndex<'_, E>,
        fs: &mut T,
        subnode: Vcn,
        following: Option<IndexEntryRange<E>>,
    ) -> Result<()> {
        // The Index Root is a level, too.
        if self.levels.len() + 1 >= MAX_INDEX_DEPTH {
            return Err(NtfsError::IndexBTreeTooDeep {
                position: index.index_root_position,
                max_depth: MAX_INDEX_DEPTH,
            });
        }
        let mut data = core::mem::take(&mut self.spare);
        let cursor = index.read_subnode(fs, subnode, &mut data)?;
        let level = TreeLevel {
            data,
            cursor,
            following,
        };
        Ok(try_push(&mut self.levels, level)?)
    }

    /// Returns the next entry of `index`, which is the same for each call.
    fn next<'a, T>(
        &'a mut self,
        index: &'a NtfsIndex<'_, E>,
        fs: &mut T,
    ) -> Option<Result<NtfsIndexEntry<'a, E>>>
    where
        T: Read + Seek,
    {
        // NTFS B-tree indexes are composed out of nodes, with multiple entries per node.
        // Each entry may have a reference to a subnode.
        // If that is the case, the subnode entries comes before the parent entry lexicographically.
        //
        // An example for an unbalanced, but otherwise valid and sorted tree:
        //
        //                                   -------------
        // INDEX ROOT NODE:                  | 4 | 5 | 6 |
        //                                   -------------
        //                                     |
        //                                 ---------
        // INDEX ALLOCATION SUBNODE:       | 1 | 3 |
        //                                 ---------
        //                                       |
        //                                     -----
        // INDEX ALLOCATION SUBNODE:           | 2 |
        //                                     -----
        //
        let entry_range = loop {
            // Get the current node level.
            let (cursor, data) = match self.levels.last_mut() {
                Some(level) => (&mut level.cursor, &level.data),
                None => (&mut self.root, &index.root_data),
            };

            if let Some(entry_range) = cursor.next(data) {
                let entry_range = iter_try!(entry_range);
                let entry = iter_try!(entry_range.to_entry(data));
                let is_last_entry = entry.flags().contains(NtfsIndexEntryFlags::LAST_ENTRY);
                // Entries with key_length == 0 on non-last positions are
                // corruption; skip them so lending iterators that borrow
                // from the yielded entry don't need a sentinel-skip loop
                // (which would conflict with the borrow checker).
                let has_key = !is_last_entry && entry.key_length() > 0;

                // Does this entry have a subnode that needs to be iterated first?
                if let Some(subnode_vcn) = entry.subnode_vcn() {
                    let subnode_vcn = iter_try!(subnode_vcn);
                    // This entry comes after the subnode lexicographically.
                    let following = has_key.then_some(entry_range);
                    iter_try!(self.enter(index, fs, subnode_vcn, following));
                } else if has_key {
                    // There is no subnode, this is not the empty "last entry",
                    // and the entry has a valid key — yield it.
                    break entry_range;
                }
            } else {
                // This node has no more entries. The walk ends if it is the Index
                // Root. Otherwise, go on in the level above with the entry that
                // comes after the node.
                let level = self.levels.pop()?;
                self.spare = level.data;
                if let Some(entry_range) = level.following {
                    break entry_range;
                }
            }
        };

        let data = match self.levels.last() {
            Some(level) => &level.data,
            None => &index.root_data,
        };
        Some(entry_range.to_entry(data))
    }
}

/// Iterator over
///   all index entries of an index,
///   sorted ascending by the index key,
///   returning an [`NtfsIndexEntry`] for each entry.
///
/// This iterator is returned from the [`NtfsIndex::entries`] function.
/// It borrows from the [`NtfsIndex`] via `'i`.  For an owning variant
/// that moves the index into the iterator, see [`NtfsOwnedIndexEntries`].
#[derive(Clone, Debug)]
pub struct NtfsIndexEntries<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    index: &'i NtfsIndex<'n, E>,
    walk: TreeWalk<E>,
}

impl<'n, 'i, E> NtfsIndexEntries<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    fn new(index: &'i NtfsIndex<'n, E>) -> Self {
        let walk = TreeWalk::new(index);

        Self { index, walk }
    }

    /// See [`Iterator::next`].
    pub fn next<'a, T>(&'a mut self, fs: &mut T) -> Option<Result<NtfsIndexEntry<'a, E>>>
    where
        T: Read + Seek,
    {
        self.walk.next(self.index, fs)
    }
}

/// Owning iterator over all index entries of an index, sorted ascending
/// by the index key.
///
/// Unlike [`NtfsIndexEntries`] (which borrows the [`NtfsIndex`] via `'i`),
/// this iterator *moves* the index into itself, eliminating the `'i`
/// lifetime.  This makes it possible to store the iterator alongside the
/// data it reads from — a pattern that is required by the traverse module
/// to stream directory entries without pre-collection.
///
/// Created by [`NtfsIndex::into_entries`].
#[derive(Clone, Debug)]
pub struct NtfsOwnedIndexEntries<'n, E>
where
    E: NtfsIndexEntryType,
{
    index: NtfsIndex<'n, E>,
    walk: TreeWalk<E>,
}

impl<'n, E> NtfsOwnedIndexEntries<'n, E>
where
    E: NtfsIndexEntryType,
{
    fn new(index: NtfsIndex<'n, E>) -> Self {
        let walk = TreeWalk::new(&index);

        Self { index, walk }
    }

    /// See [`Iterator::next`].
    pub fn next<'a, T>(&'a mut self, fs: &mut T) -> Option<Result<NtfsIndexEntry<'a, E>>>
    where
        T: Read + Seek,
    {
        self.walk.next(&self.index, fs)
    }
}

/// Internal state for [`NtfsDirEntries`].
#[derive(Clone, Debug)]
enum DotState {
    Dot,
    DotDot,
    Entries,
}

/// Iterator over directory entries that prepends synthetic `.` and `..` entries
/// before the real index entries.
///
/// Created by [`NtfsIndex::entries_with_dots`].
#[derive(Clone, Debug)]
pub struct NtfsDirEntries<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    state: DotState,
    dir_ref: NtfsFileReference,
    parent_ref: NtfsFileReference,
    inner: NtfsIndexEntries<'n, 'i, E>,
}

impl<'n, 'i, E> NtfsDirEntries<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    fn new(
        index: &'i NtfsIndex<'n, E>,
        dir_ref: NtfsFileReference,
        parent_ref: NtfsFileReference,
    ) -> Self {
        Self {
            state: DotState::Dot,
            dir_ref,
            parent_ref,
            inner: NtfsIndexEntries::new(index),
        }
    }

    /// See [`Iterator::next`].
    pub fn next<'a, T>(&'a mut self, fs: &mut T) -> Option<Result<NtfsDirEntry<'a, E>>>
    where
        T: Read + Seek,
    {
        match self.state {
            DotState::Dot => {
                self.state = DotState::DotDot;
                Some(Ok(NtfsDirEntry::CurrentDirectory(self.dir_ref)))
            }
            DotState::DotDot => {
                self.state = DotState::Entries;
                Some(Ok(NtfsDirEntry::ParentDirectory(self.parent_ref)))
            }
            DotState::Entries => match self.inner.try_next(fs) {
                Ok(Some(entry)) => Some(Ok(NtfsDirEntry::IndexEntry(entry))),
                Ok(None) => None,
                Err(e) => Some(Err(e)),
            },
        }
    }
}

impl<E> FsTryIteratorType for NtfsIndexEntries<'_, '_, E>
where
    E: NtfsIndexEntryType,
{
    type Error = NtfsError;
    type Item<'a> = NtfsIndexEntry<'a, E>;
}

impl<E, R> FsTryIterator<R> for NtfsIndexEntries<'_, '_, E>
where
    E: NtfsIndexEntryType,
    R: Read + Seek,
{
    fn try_next(&mut self, r: &mut R) -> Result<Option<NtfsIndexEntry<'_, E>>> {
        self.next(r).transpose()
    }
}

impl<E> FsTryIteratorType for NtfsOwnedIndexEntries<'_, E>
where
    E: NtfsIndexEntryType,
{
    type Error = NtfsError;
    type Item<'a> = NtfsIndexEntry<'a, E>;
}

impl<E, R> FsTryIterator<R> for NtfsOwnedIndexEntries<'_, E>
where
    E: NtfsIndexEntryType,
    R: Read + Seek,
{
    fn try_next(&mut self, r: &mut R) -> Result<Option<NtfsIndexEntry<'_, E>>> {
        self.next(r).transpose()
    }
}

impl<E> FsTryIteratorType for NtfsDirEntries<'_, '_, E>
where
    E: NtfsIndexEntryType,
{
    type Error = NtfsError;
    type Item<'a> = NtfsDirEntry<'a, E>;
}

impl<E, R> FsTryIterator<R> for NtfsDirEntries<'_, '_, E>
where
    E: NtfsIndexEntryType,
    R: Read + Seek,
{
    fn try_next(&mut self, r: &mut R) -> Result<Option<NtfsDirEntry<'_, E>>> {
        self.next(r).transpose()
    }
}

/// Helper structure to efficiently find an entry in an index, created by [`NtfsIndex::finder`].
///
/// This helper is required, because the returned entry borrows from the iterator it was created from.
/// The idea is that you copy the field(s) you need from the returned entry and then drop the entry and the finder.
pub struct NtfsIndexFinder<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    index: &'i NtfsIndex<'n, E>,
    /// The bytes of the last node that the search read.
    node: Vec<u8>,
}

impl<E> core::fmt::Debug for NtfsIndexFinder<'_, '_, E>
where
    E: NtfsIndexEntryType,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NtfsIndexFinder").finish_non_exhaustive()
    }
}

impl<'n, 'i, E> NtfsIndexFinder<'n, 'i, E>
where
    E: NtfsIndexEntryType,
{
    fn new(index: &'i NtfsIndex<'n, E>) -> Self {
        Self {
            index,
            node: Vec::new(),
        }
    }

    /// Finds an entry in this index using the given comparison function and returns an [`NtfsIndexEntry`]
    /// (if there is one).
    ///
    /// The closure receives a borrowed [`Ref`](NtfsIndexEntryKey::Ref)
    /// view of each key, avoiding per-comparison heap allocation for
    /// variable-length keys like [`NtfsFileName`].
    ///
    /// [`NtfsFileName`]: crate::structured_values::NtfsFileName
    pub fn find<'a, T, F>(&'a mut self, fs: &mut T, cmp: F) -> Option<Result<NtfsIndexEntry<'a, E>>>
    where
        T: Read + Seek,
        F: for<'k> Fn(&<E::KeyType as NtfsIndexEntryKey>::Ref<'k>) -> Ordering,
    {
        // Always (re)start by iterating through the Index Root entry ranges.
        let mut cursor = self.index.root_cursor.clone();
        let mut depth: usize = 0;

        loop {
            // Get the next entry.
            //
            // A textbook B-tree search algorithm would get the middle entry and perform binary search.
            // But we can't do that here, as we are dealing with variable-length entries.
            let data = if depth == 0 {
                &self.index.root_data
            } else {
                &self.node
            };
            let entry_range = iter_try!(cursor.next(data)?);
            let entry = iter_try!(entry_range.to_entry(data));

            // Check if this entry has a key.
            if let Some(key_ref) = entry.key_ref() {
                // The entry has a key, so compare it using the given function.
                let key_ref = iter_try!(key_ref);

                match cmp(&key_ref) {
                    Ordering::Equal => {
                        // We found what we were looking for!
                        // Recreate `entry` to please the borrow checker.
                        return Some(entry_range.to_entry(if depth == 0 {
                            &self.index.root_data
                        } else {
                            &self.node
                        }));
                    }
                    Ordering::Less => {
                        // What we are looking for comes BEFORE this entry.
                        // Hence, it must be in a subnode of this entry and we continue below.
                    }
                    Ordering::Greater => {
                        // What we are looking for comes AFTER this entry.
                        // Keep searching on the same subnode level.
                        continue;
                    }
                }
            }

            // Either this entry has no key (= is the last one on this subnode level) or
            // it comes lexicographically AFTER what we're looking for.
            // In both cases, we have to continue iterating in the subnode of this entry (if there is any).
            let subnode_vcn = iter_try!(entry.subnode_vcn()?);

            depth += 1;
            if depth >= MAX_INDEX_DEPTH {
                return Some(Err(NtfsError::IndexBTreeTooDeep {
                    position: self.index.index_root_position,
                    max_depth: MAX_INDEX_DEPTH,
                }));
            }

            cursor = iter_try!(self.index.read_subnode(fs, subnode_vcn, &mut self.node));
        }
    }
}

#[cfg(test)]
mod tests;
