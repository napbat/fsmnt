//! A small volume with each kind of stream that a driver reads.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use crate::attribute::NtfsAttributeType;
use crate::error::Result;
use crate::file::synthetic::{
    self, RECORD_SIZE, ResidentAttr, SECTOR_SIZE, change_record, file_name_value, file_record,
};
use crate::indexes::NtfsFileNameIndex;
use crate::io::ReadCursor;
use crate::{Ntfs, NtfsAttributeValueOwned, NtfsError, NtfsFile};

/// The names in the root directory, in the order of the index.
pub(super) const NAMES: [&str; 3] = ["compressed", "plain", "small"];
/// The first record of `plain`. The record after it has more data runs.
const PLAIN_RECORD: u64 = 1;
const COMPRESSED_RECORD: u64 = 3;
const SMALL_RECORD: u64 = 4;
const COMPRESSED_RECORD_DATA: u64 = 6;
/// The data runs begin after the `$UpCase` table.
const PLAIN_LCN: u16 = 600;
const COMPRESSED_LCN: u16 = 1000;
const INDEX_LCN: u16 = 1200;
const IMAGE_SECTORS: usize = 1300;
/// The clusters of a compression unit: 2 to the power of 4.
const UNIT_CLUSTERS: u8 = 16;
pub(super) const UNIT_SIZE: usize = UNIT_CLUSTERS as usize * SECTOR_SIZE;

fn int<T: TryFrom<usize>>(value: usize) -> T {
    T::try_from(value).ok().expect("the value fits")
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

/// A data run with one byte for the clusters and two for the signed distance.
fn run(clusters: u8, distance: i16) -> [u8; 4] {
    let [low, high] = distance.to_le_bytes();
    [0x21, clusters, low, high]
}

fn non_resident(
    ty: NtfsAttributeType,
    name: &str,
    compression_exponent: u8,
    runs: &[u8],
    size: usize,
) -> Vec<u8> {
    let name_bytes = utf16(name);
    let runs_offset = 72 + name_bytes.len().next_multiple_of(8);
    let mut bytes = vec![0; (runs_offset + runs.len() + 1).next_multiple_of(8)];
    let length = int::<u32>(bytes.len());
    put(&mut bytes, 0, &ty.as_u32().to_le_bytes());
    put(&mut bytes, 4, &length.to_le_bytes());
    bytes[8] = 1;
    bytes[9] = int(name_bytes.len() / 2);
    bytes[10] = 72;
    bytes[12] = u8::from(compression_exponent != 0);
    put(&mut bytes, 32, &int::<u16>(runs_offset).to_le_bytes());
    bytes[34] = compression_exponent;
    for offset in [40, 48, 56] {
        put(&mut bytes, offset, &int::<u64>(size).to_le_bytes());
    }
    put(&mut bytes, 72, &name_bytes);
    put(&mut bytes, runs_offset, runs);
    bytes
}

/// Adds an attribute after the attributes of a record.
fn add_attribute(record: &mut [u8; RECORD_SIZE], attribute: &[u8]) {
    change_record(record, |record| {
        let used = u32::from_le_bytes(*record[24..].first_chunk().expect("four bytes"));
        // The end marker has eight bytes.
        let start = usize::try_from(used).expect("the size fits") - 8;
        put(record, start, attribute);
        let end = start + attribute.len();
        put(record, end, &u32::MAX.to_le_bytes());
        put(record, 24, &int::<u32>(end + 8).to_le_bytes());
    });
}

fn resident(ty: NtfsAttributeType, name: &'static str, value: Vec<u8>) -> ResidentAttr {
    ResidentAttr {
        ty,
        instance: 0,
        name,
        value,
    }
}

fn index_entry(record: u64, key: &[u8], flags: u8, subnode: Option<u64>) -> Vec<u8> {
    let mut entry = vec![0; 16];
    put(&mut entry, 0, &(record | 1 << 48).to_le_bytes());
    put(&mut entry, 10, &int::<u16>(key.len()).to_le_bytes());
    entry[12] = flags;
    entry.extend(key);
    entry.resize(entry.len().next_multiple_of(8), 0);
    entry.extend(subnode.iter().flat_map(|vcn| vcn.to_le_bytes()));
    let length = int::<u16>(entry.len());
    put(&mut entry, 8, &length.to_le_bytes());
    entry
}

/// The header of an index node, without its entries.
fn node_header(entries_offset: usize, entries: usize, allocated: usize, flags: u8) -> Vec<u8> {
    let mut header = Vec::new();
    for value in [entries_offset, entries_offset + entries, allocated] {
        header.extend(int::<u32>(value).to_le_bytes());
    }
    header.extend([flags, 0, 0, 0]);
    header
}

/// The root directory. All names are in a node of the index allocation.
fn root_directory() -> [u8; RECORD_SIZE] {
    let last = index_entry(0, &[], 0x03, Some(0));
    let mut root = Vec::new();
    for value in [NtfsAttributeType::FileName.as_u32(), 1, 4096, 8] {
        root.extend(value.to_le_bytes());
    }
    root.extend(node_header(16, last.len(), 16 + last.len(), 1));
    root.extend(last);
    let root = resident(NtfsAttributeType::IndexRoot, "$I30", root);
    let mut record = file_record(0x0003, 1, 1, &[root]);
    let allocation = non_resident(
        NtfsAttributeType::IndexAllocation,
        "$I30",
        0,
        &run(8, INDEX_LCN.cast_signed()),
        4096,
    );
    add_attribute(&mut record, &allocation);
    record
}

fn index_node() -> Vec<u8> {
    let records = [COMPRESSED_RECORD, PLAIN_RECORD, SMALL_RECORD];
    let mut entries: Vec<u8> = NAMES
        .iter()
        .zip(records)
        .flat_map(|(name, record)| {
            index_entry(record, &file_name_value(5, 1, 1, false, name), 0, None)
        })
        .collect();
    entries.extend(index_entry(0, &[], 0x02, None));

    let mut node = vec![0; 4096];
    put(&mut node, 0, b"INDX");
    put(&mut node, 4, &40_u16.to_le_bytes());
    put(&mut node, 6, &9_u16.to_le_bytes());
    put(&mut node, 24, &node_header(40, entries.len(), 4096 - 24, 0));
    put(&mut node, 64, &entries);
    // The update sequence number, then the ends of the sectors, which are zero.
    put(&mut node, 40, &1_u16.to_le_bytes());
    for sector_end in (SECTOR_SIZE..=4096).step_by(SECTOR_SIZE) {
        put(&mut node, sector_end - 2, &1_u16.to_le_bytes());
    }
    node
}

/// The content of `plain`, whose second run comes before the first one on the
/// disk.
pub(super) fn plain_content() -> Vec<u8> {
    (0..90 * SECTOR_SIZE - 100)
        .map(|index| (index * 7 % 251).to_le_bytes()[0])
        .collect()
}

/// The content of `compressed`: a unit that is compressed, one that is not, one
/// without clusters, and a part of a unit that is compressed.
pub(super) fn compressed_content() -> Vec<u8> {
    let text = |index: usize| (index / 40 % 200).to_le_bytes()[0];
    let noise = |index: usize| (index * index % 65_521).to_le_bytes()[1];
    let content = (0..3 * UNIT_SIZE + 5000).map(|index| match index / UNIT_SIZE {
        1 => noise(index),
        2 => 0,
        _ => text(index),
    });
    content.collect()
}

/// An attribute list of `$DATA` extents: the record, the first cluster and the
/// instance of each one.
fn attribute_list(extents: &[(u64, u64, u8)]) -> ResidentAttr {
    let mut list = Vec::new();
    for (record, lowest_vcn, instance) in extents {
        let mut entry = [0; 32];
        put(
            &mut entry,
            0,
            &NtfsAttributeType::Data.as_u32().to_le_bytes(),
        );
        entry[4] = 32;
        entry[7] = 26;
        put(&mut entry, 8, &lowest_vcn.to_le_bytes());
        put(&mut entry, 16, &(record | 1 << 48).to_le_bytes());
        entry[24] = *instance;
        list.extend(entry);
    }
    resident(NtfsAttributeType::AttributeList, "", list)
}

/// A record with an attribute of the file that begins in `base`.
fn extension_record(base: u64, attribute: &[u8]) -> [u8; RECORD_SIZE] {
    let mut record = file_record(0x0001, 1, 1, &[]);
    add_attribute(&mut record, attribute);
    change_record(&mut record, |record| {
        put(record, 0x20, &(base | 1 << 48).to_le_bytes());
    });
    record
}

/// A volume with the files of [`NAMES`].
pub(super) fn image() -> Vec<u8> {
    let names = |name| {
        resident(
            NtfsAttributeType::FileName,
            "",
            file_name_value(5, 1, 1, false, name),
        )
    };

    // The second extent of `plain` is in another record, where its instance is
    // not the one of the first extent.
    let list = attribute_list(&[(PLAIN_RECORD, 0, 2), (PLAIN_RECORD + 1, 50, 0)]);
    let mut plain = file_record(0x0001, 1, 1, &[list, names("plain")]);
    let content = plain_content();
    let data = |runs: &[u8], size| non_resident(NtfsAttributeType::Data, "", 0, runs, size);
    let mut first = data(&run(50, PLAIN_LCN.cast_signed()), content.len());
    first[14] = 2;
    add_attribute(&mut plain, &first);
    let mut second = data(&run(40, PLAIN_LCN.cast_signed() - 60), 0);
    second[16] = 50;
    let plain_data = extension_record(PLAIN_RECORD, &second);

    let small = resident(NtfsAttributeType::Data, "", b"small content".to_vec());
    let small = file_record(0x0001, 1, 1, &[names("small"), small]);

    let compressed_bytes = compressed_content();
    let mut runs = Vec::new();
    let mut clusters = Vec::new();
    let mut previous = 0;
    for unit in compressed_bytes.chunks(UNIT_SIZE) {
        if unit.iter().all(|byte| *byte == 0) {
            runs.extend([0x01, UNIT_CLUSTERS]);
            continue;
        }
        let place = COMPRESSED_LCN + int::<u16>(clusters.len() / SECTOR_SIZE);
        let mut encoded = vec![0; 2 * UNIT_SIZE];
        let mut stored = encode_lznt1(unit, &mut encoded).to_vec();
        if stored.len().div_ceil(SECTOR_SIZE) >= usize::from(UNIT_CLUSTERS) {
            stored = unit.to_vec();
        }
        stored.resize(stored.len().next_multiple_of(SECTOR_SIZE), 0);
        let used = int::<u8>(stored.len() / SECTOR_SIZE);
        runs.extend(run(used, place.cast_signed() - previous));
        previous = place.cast_signed();
        if used < UNIT_CLUSTERS {
            runs.extend([0x01, UNIT_CLUSTERS - used]);
        }
        clusters.extend(stored);
    }
    let data = non_resident(
        NtfsAttributeType::Data,
        "",
        4,
        &runs,
        compressed_bytes.len(),
    );
    // All extents of `compressed` are in another record.
    let list = attribute_list(&[(COMPRESSED_RECORD_DATA, 0, 0)]);
    let compressed = file_record(0x0001, 1, 1, &[list, names("compressed")]);
    let compressed_data = extension_record(COMPRESSED_RECORD, &data);

    let root = root_directory();
    let records = [plain, plain_data, compressed, small, root, compressed_data];
    let mut image = synthetic::mft_image_with_upcase(&records);
    image.resize(IMAGE_SECTORS * SECTOR_SIZE, 0);
    let at = |lcn: u16| usize::from(lcn) * SECTOR_SIZE;
    put(&mut image, at(PLAIN_LCN), &content[..50 * SECTOR_SIZE]);
    put(&mut image, at(PLAIN_LCN - 60), &content[50 * SECTOR_SIZE..]);
    put(&mut image, at(COMPRESSED_LCN), &clusters);
    put(&mut image, at(INDEX_LCN), &index_node());
    image
}

/// Encodes a unit with matches of the byte before, which is enough for a test.
fn encode_lznt1<'o>(unit: &[u8], output: &'o mut [u8]) -> &'o [u8] {
    let mut end = 0;
    for chunk in unit.chunks(4096) {
        let start = end;
        end += 2;
        let mut place = 0;
        while place < chunk.len() && end - start < 4096 {
            let flags = end;
            end += 1;
            output[flags] = 0;
            for bit in 0..8 {
                if place == chunk.len() {
                    break;
                }
                // The length has at least four bits at each place.
                let same = (place > 0)
                    .then(|| chunk[place..].iter().take(18))
                    .into_iter()
                    .flatten()
                    .take_while(|byte| **byte == chunk[place - 1])
                    .count();
                if same >= 3 {
                    output[flags] |= 1 << bit;
                    put(output, end, &int::<u16>(same - 3).to_le_bytes());
                    end += 2;
                    place += same;
                } else {
                    output[end] = chunk[place];
                    end += 1;
                    place += 1;
                }
            }
        }
        if place < chunk.len() {
            end = start + 2 + chunk.len();
            put(
                output,
                start,
                &(0x3000 | int::<u16>(chunk.len() - 1)).to_le_bytes(),
            );
            put(output, start + 2, chunk);
        } else {
            put(
                output,
                start,
                &(0xB000 | int::<u16>(end - start - 3)).to_le_bytes(),
            );
        }
    }
    &output[..end]
}

/// Opens the volume, as a driver does.
pub(super) fn open(source: &[u8]) -> Result<Ntfs> {
    let mut reader = ReadCursor::new(source);
    let mut ntfs = Ntfs::new(&mut reader)?;
    ntfs.read_upcase_table(&mut reader)?;
    Ok(ntfs)
}

pub(super) fn lookup<'n>(
    ntfs: &'n Ntfs,
    reader: &mut (impl crate::io::Read + crate::io::Seek),
    name: &str,
) -> Result<NtfsFile<'n>> {
    let index = ntfs.root_directory(reader)?.directory_index(reader)?;
    let mut finder = index.finder();
    NtfsFileNameIndex::find_case_insensitive(&mut finder, ntfs, reader, name)
        .expect("the directory has the name")?
        .to_file(ntfs, reader)
}

pub(super) fn open_data(
    ntfs: &Ntfs,
    reader: &mut (impl crate::io::Read + crate::io::Seek),
    name: &str,
) -> Result<NtfsAttributeValueOwned> {
    let file = lookup(ntfs, reader, name)?;
    let data = file.data(reader, "").expect("the file has data")?;
    data.to_attribute()?.value(reader)?.into_owned(reader)
}

pub(super) fn list(ntfs: &Ntfs, source: &[u8]) -> Result<Vec<String>> {
    let mut reader = ReadCursor::new(source);
    let root = ntfs.root_directory(&mut reader)?;
    let index = root.directory_index(&mut reader)?;
    let mut names = Vec::new();
    let mut entries = index.entries();
    while let Some(entry) = entries.next(&mut reader) {
        let entry = entry?;
        let name = entry.key_ref().expect("the entry has a name")?.try_name()?;
        try_push(&mut names, name)?;
    }
    Ok(names)
}

pub(super) fn is_out_of_memory(error: &NtfsError) -> bool {
    matches!(error, NtfsError::OutOfMemory)
}
