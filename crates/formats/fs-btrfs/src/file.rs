//! File-extent assembly, sparse ranges, and transparent decompression.

use alloc::vec::Vec;

use crate::item::{Compression, EXTENT_DATA_KEY, ExtentKind, FileExtent};
use crate::{Btrfs, BtrfsEntry, BtrfsError, DiskKey, Result};
use fsmnt_parser_core::io::{ReadAt, read_growing};
use fsmnt_parser_core::memory::{Spare, try_zeroed};

mod compression;

#[cfg(feature = "fuzzing")]
pub(crate) use compression::decompress;
use compression::{DecodeScratch, decompress_into};

/// Detached file metadata and extent maps for repeated positioned reads.
///
/// Opening this handle walks the file's committed and pending tree-log extent
/// records once. The handle owns that compact mapping, so later reads avoid
/// reparsing tree blocks or allocating temporary extent vectors. It does not
/// own device data; reads still go through the [`Btrfs`] volume that created
/// it. Many threads can read one handle at the same time.
#[derive(Debug)]
pub struct BtrfsFile {
    size: u64,
    verify_checksums: bool,
    committed: Vec<FileExtent>,
    logged: Vec<FileExtent>,
    read_cache: Spare<ExtentReadCache>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtentLayer {
    Committed,
    Logged,
}

#[derive(Debug)]
struct DecodedExtent {
    layer: ExtentLayer,
    file_offset: u64,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
struct ExtentReadCache {
    decoded: Option<DecodedExtent>,
    encoded: Vec<u8>,
    scratch: DecodeScratch,
}

impl DecodedExtent {
    fn matches(&self, layer: ExtentLayer, extent: &FileExtent) -> bool {
        self.layer == layer && self.file_offset == extent.file_offset
    }
}

impl BtrfsFile {
    /// Logical file size in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.size
    }

    /// Whether the file has no logical bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Read file bytes at `offset` without changing cursor state.
    ///
    /// Sparse and preallocated ranges produce zeroes. Compressed extents are
    /// decompressed.
    ///
    /// # Errors
    ///
    /// Returns a mapping, decompression, checksum, range, or I/O error.
    pub fn read_at<R: ReadAt>(
        &self,
        volume: &Btrfs<R>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let buffer_length = u64::try_from(buffer.len()).map_err(|_| BtrfsError::IntegerOverflow)?;
        let read_length = self.size.saturating_sub(offset).min(buffer_length);
        let read_length = usize::try_from(read_length).map_err(|_| BtrfsError::IntegerOverflow)?;
        if read_length == 0 {
            return Ok(0);
        }

        let mut cache = self.read_cache.take().unwrap_or_default();
        let result = self.read_extents(volume, offset, &mut buffer[..read_length], &mut cache);
        self.read_cache.put(cache);
        result?;
        Ok(read_length)
    }

    fn read_extents<R: ReadAt>(
        &self,
        volume: &Btrfs<R>,
        offset: u64,
        output: &mut [u8],
        cache: &mut ExtentReadCache,
    ) -> Result<()> {
        output.fill(0);
        let range_end = offset
            .checked_add(u64::try_from(output.len()).map_err(|_| BtrfsError::IntegerOverflow)?)
            .ok_or(BtrfsError::IntegerOverflow)?;
        for extent in extent_candidates(&self.committed, offset, range_end) {
            volume.apply_extent_range(
                extent,
                ExtentLayer::Committed,
                offset,
                output,
                self.verify_checksums,
                cache,
            )?;
        }
        for extent in extent_candidates(&self.logged, offset, range_end) {
            clear_extent_range(extent, offset, output)?;
            volume.apply_extent_range(
                extent,
                ExtentLayer::Logged,
                offset,
                output,
                self.verify_checksums,
                cache,
            )?;
        }
        Ok(())
    }

    /// Read the complete file into one newly allocated buffer.
    ///
    /// # Errors
    ///
    /// Returns a checked allocation, mapping, decompression, checksum, range,
    /// or I/O error.
    pub fn read_all<R: ReadAt>(&self, volume: &Btrfs<R>) -> Result<Vec<u8>> {
        let size = self.size;
        let mut output = Vec::new();
        read_growing(
            &mut output,
            usize::try_from(size).map_err(|_| BtrfsError::FileTooLarge { size })?,
            || BtrfsError::OutOfMemory,
            |offset, chunk| self.read_at(volume, offset, chunk),
        )?;
        Ok(output)
    }
}

impl<R: ReadAt> Btrfs<R> {
    /// Open a reusable file handle with its complete extent mapping.
    ///
    /// Regular files and symbolic-link targets are accepted. The resulting
    /// handle is independent of the volume's current reader position and can
    /// be retained across adjacent reads.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotAFile`] for other inode kinds, or an inode,
    /// tree, extent-parsing, allocation, or I/O error.
    pub fn open_file(&self, entry: BtrfsEntry) -> Result<BtrfsFile> {
        let inode = self.inode(entry)?;
        if !inode.file_type().has_file_data() {
            return Err(BtrfsError::NotAFile);
        }

        let size = inode.size();
        if size == 0 {
            return Ok(BtrfsFile {
                size,
                verify_checksums: inode.has_data_checksums(),
                committed: Vec::new(),
                logged: Vec::new(),
                read_cache: Spare::new(),
            });
        }

        let root = self.lookup_tree_root(entry.tree_id())?;
        let start_key = DiskKey {
            object_id: entry.object_id(),
            item_type: EXTENT_DATA_KEY,
            offset: 0,
        };
        let end_key = DiskKey {
            offset: size.checked_sub(1).ok_or(BtrfsError::IntegerOverflow)?,
            ..start_key
        };
        let sector_size = self.superblock().sector_size();
        let committed = parse_extent_layer(
            self.collect_items_raw(root, start_key, end_key)?,
            sector_size,
        )?;
        let logged = parse_extent_layer(
            self.logged_file_extents(entry.tree_id(), entry.object_id(), 0, end_key.offset)?,
            sector_size,
        )?;
        Ok(BtrfsFile {
            size,
            verify_checksums: inode.has_data_checksums(),
            committed,
            logged,
            read_cache: Spare::new(),
        })
    }

    /// Read all bytes of a regular file or symbolic-link target.
    ///
    /// Sparse and preallocated ranges are returned as zeroes. Zlib, LZO, and
    /// Zstandard extents are decompressed transparently.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotAFile`] for other inode kinds, or a checked
    /// allocation, tree, mapping, encoding, decompression, or I/O error.
    pub fn read_file(&self, entry: BtrfsEntry) -> Result<Vec<u8>> {
        let file = self.open_file(entry)?;
        file.read_all(self)
    }

    /// Read a bounded range of a regular file or symbolic-link target.
    ///
    /// At most `buffer.len()` bytes are written. Sparse and preallocated
    /// ranges produce zeroes, and reads at or beyond the inode size return
    /// zero. The encoded and decoded buffers of a compressed extent each have
    /// at most 128 KiB, the limit of Btrfs.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::NotAFile`] for other inode kinds, or a tree,
    /// mapping, encoding, decompression, checksum, range, or I/O error.
    pub fn read_file_range(
        &self,
        entry: BtrfsEntry,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let inode = self.inode(entry)?;
        if !inode.file_type().has_file_data() {
            return Err(BtrfsError::NotAFile);
        }
        self.read_file_range_known_size(
            entry,
            inode.size(),
            inode.has_data_checksums(),
            offset,
            buffer,
        )
    }

    fn read_file_range_known_size(
        &self,
        entry: BtrfsEntry,
        file_size: u64,
        verify_checksums: bool,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let buffer_length = u64::try_from(buffer.len()).map_err(|_| BtrfsError::IntegerOverflow)?;
        let read_length = file_size.saturating_sub(offset).min(buffer_length);
        let read_length = usize::try_from(read_length).map_err(|_| BtrfsError::IntegerOverflow)?;
        if read_length == 0 {
            return Ok(0);
        }
        let output = &mut buffer[..read_length];
        output.fill(0);
        let range_end = offset
            .checked_add(u64::try_from(read_length).map_err(|_| BtrfsError::IntegerOverflow)?)
            .ok_or(BtrfsError::IntegerOverflow)?;
        let root = self.lookup_tree_root(entry.tree_id())?;
        let start_key = DiskKey {
            object_id: entry.object_id(),
            item_type: EXTENT_DATA_KEY,
            offset,
        };
        let end_key = DiskKey {
            object_id: entry.object_id(),
            item_type: EXTENT_DATA_KEY,
            offset: range_end
                .checked_sub(1)
                .ok_or(BtrfsError::IntegerOverflow)?,
        };
        let predecessor = self.find_predecessor(root, start_key)?.filter(|item| {
            item.key.object_id == entry.object_id() && item.key.item_type == EXTENT_DATA_KEY
        });
        let collection_start = predecessor.as_ref().map_or(start_key, |item| item.key);
        let mut items = self.collect_items_raw(root, collection_start, end_key)?;
        if let Some(predecessor) = predecessor
            && items.first().is_none_or(|item| item.key != predecessor.key)
        {
            items.try_reserve(1)?;
            items.insert(0, predecessor);
        }

        let sector_size = self.superblock().sector_size();
        let committed = parse_extent_layer(items, sector_size)?;
        let mut read_cache = ExtentReadCache::default();
        for extent in &committed {
            self.apply_extent_range(
                extent,
                ExtentLayer::Committed,
                offset,
                output,
                verify_checksums,
                &mut read_cache,
            )?;
        }
        let logged =
            self.logged_file_extents(entry.tree_id(), entry.object_id(), offset, end_key.offset)?;
        let logged = parse_extent_layer(logged, sector_size)?;
        for extent in &logged {
            clear_extent_range(extent, offset, output)?;
            self.apply_extent_range(
                extent,
                ExtentLayer::Logged,
                offset,
                output,
                verify_checksums,
                &mut read_cache,
            )?;
        }
        Ok(read_length)
    }

    fn apply_extent_range(
        &self,
        extent: &FileExtent,
        layer: ExtentLayer,
        request_offset: u64,
        output: &mut [u8],
        verify_checksums: bool,
        read_cache: &mut ExtentReadCache,
    ) -> Result<()> {
        let Some(window) = extent_window(extent, request_offset, output.len())? else {
            return Ok(());
        };
        if extent.kind == ExtentKind::Preallocated
            || (extent.kind == ExtentKind::Regular && extent.disk_logical == 0)
        {
            return Ok(());
        }

        match extent.kind {
            ExtentKind::Inline if extent.compression == Compression::None => copy_window(
                output,
                window.destination_start,
                &extent.inline_data,
                usize::try_from(window.extent_offset).map_err(|_| BtrfsError::IntegerOverflow)?,
                window.length,
            ),
            ExtentKind::Inline => {
                let required_output = window
                    .extent_offset
                    .checked_add(
                        u64::try_from(window.length).map_err(|_| BtrfsError::IntegerOverflow)?,
                    )
                    .ok_or(BtrfsError::IntegerOverflow)?;
                if required_output > extent.ram_bytes {
                    return Err(BtrfsError::InvalidFileExtentRange);
                }
                let decoded = self.decode_extent(extent, layer, verify_checksums, read_cache)?;
                copy_window(
                    output,
                    window.destination_start,
                    decoded,
                    usize::try_from(window.extent_offset)
                        .map_err(|_| BtrfsError::IntegerOverflow)?,
                    window.length,
                )
            }
            ExtentKind::Regular if extent.compression == Compression::None => {
                self.read_uncompressed_extent_range(extent, window, output, verify_checksums)
            }
            ExtentKind::Regular => {
                let window_length =
                    u64::try_from(window.length).map_err(|_| BtrfsError::IntegerOverflow)?;
                let required_output = extent
                    .extent_offset
                    .checked_add(window.extent_offset)
                    .and_then(|offset| offset.checked_add(window_length))
                    .ok_or(BtrfsError::IntegerOverflow)?;
                if required_output > extent.ram_bytes {
                    return Err(BtrfsError::InvalidFileExtentRange);
                }
                let source_offset = extent
                    .extent_offset
                    .checked_add(window.extent_offset)
                    .ok_or(BtrfsError::IntegerOverflow)?;
                let source_offset =
                    usize::try_from(source_offset).map_err(|_| BtrfsError::IntegerOverflow)?;
                let data = self.decode_extent(extent, layer, verify_checksums, read_cache)?;
                copy_window(
                    output,
                    window.destination_start,
                    data,
                    source_offset,
                    window.length,
                )
            }
            ExtentKind::Preallocated => Ok(()),
        }
    }

    fn read_uncompressed_extent_range(
        &self,
        extent: &FileExtent,
        window: ExtentWindow,
        output: &mut [u8],
        verify_checksums: bool,
    ) -> Result<()> {
        let (logical, length, source_offset) = uncompressed_read_window(
            extent,
            window.extent_offset,
            window.length,
            self.superblock().sector_size(),
        )?;
        if source_offset == 0 && length == window.length {
            let destination_end = window
                .destination_start
                .checked_add(window.length)
                .ok_or(BtrfsError::IntegerOverflow)?;
            let destination = output
                .get_mut(window.destination_start..destination_end)
                .ok_or(BtrfsError::InvalidFileExtentRange)?;
            return self.read_extent_bytes_into(logical, destination, verify_checksums);
        }

        let mut data = try_zeroed(length)?;
        self.read_extent_bytes_into(logical, &mut data, verify_checksums)?;
        copy_window(
            output,
            window.destination_start,
            &data,
            source_offset,
            window.length,
        )
    }

    fn decode_extent<'a>(
        &self,
        extent: &FileExtent,
        layer: ExtentLayer,
        verify_checksums: bool,
        cache: &'a mut ExtentReadCache,
    ) -> Result<&'a [u8]> {
        let cache_hit = cache
            .decoded
            .as_ref()
            .is_some_and(|decoded| decoded.matches(layer, extent));
        if cache_hit {
            return cache
                .decoded
                .as_ref()
                .map(|decoded| decoded.data.as_slice())
                .ok_or(BtrfsError::InvalidFileExtentRange);
        }

        let mut decoded = cache
            .decoded
            .take()
            .map_or_else(Vec::new, |cached| cached.data);
        let encoded = if extent.kind == ExtentKind::Inline {
            extent.inline_data.as_slice()
        } else {
            if extent.disk_bytes > self.active_total_bytes() {
                return Err(BtrfsError::InvalidFileExtentRange);
            }
            let disk_length =
                usize::try_from(extent.disk_bytes).map_err(|_| BtrfsError::IntegerOverflow)?;
            resize_zeroed(&mut cache.encoded, disk_length)?;
            self.read_extent_bytes_into(extent.disk_logical, &mut cache.encoded, verify_checksums)?;
            cache.encoded.as_slice()
        };
        decompress_into(
            extent.disk_logical,
            encoded,
            extent.compression,
            extent.ram_bytes,
            self.superblock().sector_size(),
            &mut cache.scratch,
            &mut decoded,
        )?;
        cache.decoded = Some(DecodedExtent {
            layer,
            file_offset: extent.file_offset,
            data: decoded,
        });
        cache
            .decoded
            .as_ref()
            .map(|decoded| decoded.data.as_slice())
            .ok_or(BtrfsError::InvalidFileExtentRange)
    }

    fn read_extent_bytes_into(
        &self,
        logical: u64,
        data: &mut [u8],
        verify_checksums: bool,
    ) -> Result<()> {
        let replica_count = if verify_checksums {
            self.data_replica_count(logical)?
        } else {
            1
        };
        let mut last_error = None;
        for replica in 0..replica_count {
            if let Err(error) = self.read_data_logical_exact_from_replica(logical, data, replica) {
                last_error = Some(error);
                continue;
            }
            if !verify_checksums {
                return Ok(());
            }
            match self.verify_data_checksums(logical, data) {
                Ok(()) => return Ok(()),
                Err(error @ BtrfsError::InvalidChecksum { .. }) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error.unwrap_or(BtrfsError::LogicalAddressUnmapped { logical }))
    }
}

fn extent_candidates(
    extents: &[FileExtent],
    request_start: u64,
    request_end: u64,
) -> &[FileExtent] {
    let after_start = extents.partition_point(|extent| extent.file_offset <= request_start);
    let first = after_start.saturating_sub(1);
    let candidates = &extents[first..];
    let count = candidates.partition_point(|extent| extent.file_offset < request_end);
    &candidates[..count]
}

fn parse_extent_layer(
    items: Vec<crate::tree::TreeItem>,
    sector_size: u32,
) -> Result<Vec<FileExtent>> {
    let mut extents = Vec::new();
    extents.try_reserve_exact(items.len())?;
    let mut previous_end = None;
    for item in items {
        let extent = FileExtent::parse(item.key, &item.data, sector_size)?;
        if previous_end.is_some_and(|end| end > extent.file_offset) {
            return Err(BtrfsError::InvalidFileExtentRange);
        }
        previous_end = Some(extent.file_range_end(sector_size)?);
        extents.push(extent);
    }
    Ok(extents)
}

fn clear_extent_range(extent: &FileExtent, request_offset: u64, output: &mut [u8]) -> Result<()> {
    let Some(window) = extent_window(extent, request_offset, output.len())? else {
        return Ok(());
    };
    let end = window
        .destination_start
        .checked_add(window.length)
        .ok_or(BtrfsError::IntegerOverflow)?;
    output
        .get_mut(window.destination_start..end)
        .ok_or(BtrfsError::InvalidFileExtentRange)?
        .fill(0);
    Ok(())
}

#[derive(Clone, Copy)]
struct ExtentWindow {
    destination_start: usize,
    extent_offset: u64,
    length: usize,
}

fn extent_window(
    extent: &FileExtent,
    request_offset: u64,
    output_length: usize,
) -> Result<Option<ExtentWindow>> {
    let extent_length = if extent.kind == ExtentKind::Inline {
        extent.ram_bytes
    } else {
        extent.logical_bytes
    };
    let extent_end = extent
        .file_offset
        .checked_add(extent_length)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let request_end = request_offset
        .checked_add(u64::try_from(output_length).map_err(|_| BtrfsError::IntegerOverflow)?)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let overlap_start = extent.file_offset.max(request_offset);
    let overlap_end = extent_end.min(request_end);
    if overlap_start >= overlap_end {
        return Ok(None);
    }
    Ok(Some(ExtentWindow {
        destination_start: usize::try_from(overlap_start - request_offset)
            .map_err(|_| BtrfsError::IntegerOverflow)?,
        extent_offset: overlap_start - extent.file_offset,
        length: usize::try_from(overlap_end - overlap_start)
            .map_err(|_| BtrfsError::IntegerOverflow)?,
    }))
}

fn uncompressed_read_window(
    extent: &FileExtent,
    range_offset: u64,
    copy_length: usize,
    sector_size: u32,
) -> Result<(u64, usize, usize)> {
    if sector_size == 0 {
        return Err(BtrfsError::InvalidFileExtentRange);
    }
    let sector_size = u64::from(sector_size);
    let extent_offset = extent
        .extent_offset
        .checked_add(range_offset)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let requested_logical = extent
        .disk_logical
        .checked_add(extent_offset)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let logical = requested_logical - (requested_logical % sector_size);
    let source_offset = requested_logical - logical;
    let required_length = source_offset
        .checked_add(u64::try_from(copy_length).map_err(|_| BtrfsError::IntegerOverflow)?)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let read_length = required_length
        .checked_add(sector_size - 1)
        .ok_or(BtrfsError::IntegerOverflow)?
        / sector_size
        * sector_size;
    let disk_start = logical
        .checked_sub(extent.disk_logical)
        .ok_or(BtrfsError::InvalidFileExtentRange)?;
    let disk_end = disk_start
        .checked_add(read_length)
        .ok_or(BtrfsError::IntegerOverflow)?;
    if disk_end > extent.disk_bytes {
        return Err(BtrfsError::InvalidFileExtentRange);
    }
    let length = usize::try_from(read_length).map_err(|_| BtrfsError::IntegerOverflow)?;
    let source_offset = usize::try_from(source_offset).map_err(|_| BtrfsError::IntegerOverflow)?;
    Ok((logical, length, source_offset))
}

fn copy_window(
    output: &mut [u8],
    destination_start: usize,
    source: &[u8],
    source_offset: usize,
    length: usize,
) -> Result<()> {
    let source_end = source_offset
        .checked_add(length)
        .ok_or(BtrfsError::IntegerOverflow)?;
    let destination_end = destination_start
        .checked_add(length)
        .ok_or(BtrfsError::IntegerOverflow)?;
    if source_end > source.len() || destination_end > output.len() {
        return Err(BtrfsError::InvalidFileExtentRange);
    }
    output[destination_start..destination_end].copy_from_slice(&source[source_offset..source_end]);
    Ok(())
}

/// Makes a buffer `length` zero bytes long, and keeps its memory if it suffices.
fn resize_zeroed(output: &mut Vec<u8>, length: usize) -> Result<()> {
    output.clear();
    output.try_reserve_exact(length)?;
    output.resize(length, 0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extent_window_clamps_tail_to_requested_range() {
        let extent = FileExtent {
            file_offset: 3,
            ram_bytes: 4,
            compression: Compression::None,
            kind: ExtentKind::Regular,
            inline_data: Vec::new(),
            disk_logical: 4096,
            disk_bytes: 4096,
            extent_offset: 0,
            logical_bytes: 4,
        };
        let window = extent_window(&extent, 0, 5)
            .expect("window")
            .expect("overlap");
        assert_eq!(window.destination_start, 3);
        assert_eq!(window.extent_offset, 0);
        assert_eq!(window.length, 2);
    }

    #[test]
    fn copy_window_selects_shared_extent_bytes() {
        let mut output = [0_u8; 4];
        copy_window(&mut output, 0, b"prefixDATA", 6, 4).expect("copy");
        assert_eq!(&output, b"DATA");
    }

    #[test]
    fn sector_rounded_tail_is_clamped_to_inode_size() {
        let extent = FileExtent {
            file_offset: 1_441_792,
            ram_bytes: 110_592,
            compression: Compression::None,
            kind: ExtentKind::Regular,
            inline_data: Vec::new(),
            disk_logical: 4096,
            disk_bytes: 110_592,
            extent_offset: 0,
            logical_bytes: 110_592,
        };
        let window = extent_window(&extent, 0, 1_551_104)
            .expect("window")
            .expect("overlap");
        assert_eq!(window.length, 109_312);
    }

    #[test]
    fn impossible_buffer_capacity_is_reported_without_allocating() {
        assert!(matches!(
            resize_zeroed(&mut Vec::new(), usize::MAX),
            Err(BtrfsError::OutOfMemory)
        ));
    }

    #[test]
    fn read_all_fails_at_the_first_missing_extent_of_a_huge_file() {
        let Some(image) = fsmnt_testkit::read_optional_fixture(
            env!("CARGO_MANIFEST_DIR"),
            "testdata/btrfs-basic.img",
        ) else {
            return;
        };
        let volume = Btrfs::new(image).expect("volume");
        let size = 1_u64 << 40;
        let file = BtrfsFile {
            size,
            verify_checksums: false,
            committed: alloc::vec![FileExtent {
                file_offset: 0,
                ram_bytes: size,
                compression: Compression::None,
                kind: ExtentKind::Regular,
                inline_data: Vec::new(),
                disk_logical: 1 << 50,
                disk_bytes: size,
                extent_offset: 0,
                logical_bytes: size,
            }],
            logged: Vec::new(),
            read_cache: Spare::new(),
        };
        let error = file.read_all(&volume).expect_err("the size is false");
        assert!(!matches!(error, BtrfsError::OutOfMemory), "{error}");
    }

    #[test]
    fn uncompressed_extent_reads_only_the_selected_sector_window() {
        let extent = FileExtent {
            file_offset: 0,
            ram_bytes: 16_384,
            compression: Compression::None,
            kind: ExtentKind::Regular,
            inline_data: Vec::new(),
            disk_logical: 0x10_0000,
            disk_bytes: 16_384,
            extent_offset: 4096,
            logical_bytes: 4096,
        };

        assert_eq!(
            uncompressed_read_window(&extent, 1, 1, 4096).expect("one byte"),
            (0x10_1000, 4096, 1)
        );
    }

    #[test]
    fn uncompressed_extent_rejects_a_window_beyond_disk_bytes() {
        let extent = FileExtent {
            file_offset: 0,
            ram_bytes: 8192,
            compression: Compression::None,
            kind: ExtentKind::Regular,
            inline_data: Vec::new(),
            disk_logical: 0x10_0000,
            disk_bytes: 4096,
            extent_offset: 4096,
            logical_bytes: 4096,
        };

        assert!(matches!(
            uncompressed_read_window(&extent, 0, 1, 4096),
            Err(BtrfsError::InvalidFileExtentRange)
        ));
    }
}
