//! The synthetic image with one FILE record.

use crate::attribute::NtfsAttributeType;
use crate::file::NtfsFile;
use crate::ntfs::Ntfs;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use fsmnt_testkit::Cursor;

/// Byte position of the synthetic FILE record inside the image.
/// Chosen well clear of the 512-byte boot sector.
pub(super) const RECORD_POSITION: u64 = 4096;

/// Size of the synthetic FILE record (matches the boot sector's
/// `clusters_per_mft_record = -10` => 2^10 = 1024 bytes).
pub(super) const RECORD_SIZE: usize = 1024;

/// Offset of the first attribute within the synthetic FILE record,
/// placed just after the 16-byte header + 6-byte update sequence array.
pub(super) const FIRST_ATTRIBUTE_OFFSET: usize = 56;

/// Builds a minimal valid 512-byte NTFS boot sector that `Ntfs::new`
/// accepts: NTFS OEM ID, 512-byte sectors, 1 sector/cluster
/// (`cluster_size` = 512), 1 KiB MFT records, and the 0x55AA signature.
pub(super) fn make_boot_sector() -> [u8; 512] {
    let mut bs = [0u8; 512];
    bs[3..11].copy_from_slice(b"NTFS    "); // OEM ID (offset 0x03)
    bs[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
    bs[0x0D] = 1; // sectors_per_cluster => cluster_size 512
    bs[0x28..0x30].copy_from_slice(&8192u64.to_le_bytes()); // total_sectors
    bs[0x30..0x38].copy_from_slice(&1u64.to_le_bytes()); // mft_lcn (>0)
    bs[0x38..0x40].copy_from_slice(&2u64.to_le_bytes()); // mft_mirror_lcn (>0)
    bs[0x40] = 0xF6; // clusters_per_mft_record = -10 => 1024-byte records
    bs[0x48..0x50].copy_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes()); // serial
    bs[510] = 0x55;
    bs[511] = 0xAA;
    bs
}

/// Builds a 1 KiB FILE record whose first attribute starts at
/// `FIRST_ATTRIBUTE_OFFSET` and is initialised from `attr`. The update
/// sequence array is laid out so `Record::fixup` succeeds (the two
/// per-sector USN slots at offsets 510 and 1022 carry the USN before
/// fixup, and the array supplies their fixed-up values afterwards).
pub(super) fn make_file_record(attr: &[u8]) -> Vec<u8> {
    let mut rec = vec![0u8; RECORD_SIZE];
    // RecordHeader: "FILE" signature.
    rec[0..4].copy_from_slice(b"FILE");
    // update_sequence_offset = 0x30 (offset 4).
    rec[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    // update_sequence_count = 3 (1 USN + 2 array entries) (offset 6).
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    // Update sequence array at 0x30: USN, then two fixup values.
    let usn = 0x0001u16;
    rec[0x30..0x32].copy_from_slice(&usn.to_le_bytes()); // USN
    rec[0x32..0x34].copy_from_slice(&0xAAAAu16.to_le_bytes()); // sector 0 value
    rec[0x34..0x36].copy_from_slice(&0xBBBBu16.to_le_bytes()); // sector 1 value
    // Per-sector USN slots must equal the USN for fixup to validate.
    rec[510..512].copy_from_slice(&usn.to_le_bytes());
    rec[1022..1024].copy_from_slice(&usn.to_le_bytes());

    // FileRecordHeader fields (after the 16-byte RecordHeader).
    rec[16..18].copy_from_slice(&1u16.to_le_bytes()); // sequence_number
    rec[18..20].copy_from_slice(&1u16.to_le_bytes()); // hard_link_count
    // first_attribute_offset (offset 20).
    rec[20..22].copy_from_slice(
        &u16::try_from(FIRST_ATTRIBUTE_OFFSET)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    rec[22..24].copy_from_slice(&1u16.to_le_bytes()); // flags (IN_USE)
    rec[24..28].copy_from_slice(
        &u32::try_from(RECORD_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // data_size
    rec[28..32].copy_from_slice(
        &u32::try_from(RECORD_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // allocated_size

    rec[FIRST_ATTRIBUTE_OFFSET..FIRST_ATTRIBUTE_OFFSET + attr.len()].copy_from_slice(attr);
    rec
}

/// Assembles a full in-memory NTFS image: boot sector, padding, and a
/// single FILE record at `RECORD_POSITION`.
pub(super) fn make_image(attr: &[u8]) -> Cursor<Vec<u8>> {
    let mut data =
        vec![0u8; usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE];
    data[0..512].copy_from_slice(&make_boot_sector());
    let record = make_file_record(attr);
    data[usize::try_from(RECORD_POSITION).expect("test value fits usize")
        ..usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE]
        .copy_from_slice(&record);
    Cursor::new(data)
}

/// A resident `$DATA` attribute (type 0x80) whose value is `value`,
/// with the given attribute `flags` and an attribute `name`
/// (UTF-16 code points, 2 bytes each). Layout follows
/// `NtfsResidentAttributeHeader`.
pub(super) fn resident_attribute(value: &[u8], flags: u16, name_utf16: &[u16]) -> Vec<u8> {
    let header = 24usize; // resident header rounded up to 8 bytes
    let name_offset = header;
    let name_bytes = name_utf16.len() * 2;
    let value_offset = name_offset + name_bytes;
    let attribute_length = value_offset + value.len();

    let mut attr = vec![0u8; attribute_length];
    attr[0..4].copy_from_slice(&NtfsAttributeType::Data.as_u32().to_le_bytes()); // ty
    attr[4..8].copy_from_slice(
        &u32::try_from(attribute_length)
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // length
    attr[8] = 0; // is_non_resident = 0 (resident)
    attr[9] = u8::try_from(name_utf16.len()).expect("test value fits u8"); // name_length (chars)
    attr[10..12].copy_from_slice(
        &u16::try_from(name_offset)
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // name_offset
    attr[12..14].copy_from_slice(&flags.to_le_bytes()); // flags
    attr[14..16].copy_from_slice(&7u16.to_le_bytes()); // instance
    attr[16..20].copy_from_slice(
        &u32::try_from(value.len())
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // value_length
    attr[20..22].copy_from_slice(
        &u16::try_from(value_offset)
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // value_offset
    attr[22] = 0; // indexed_flag
    for (i, cp) in name_utf16.iter().enumerate() {
        attr[name_offset + i * 2..name_offset + i * 2 + 2].copy_from_slice(&cp.to_le_bytes());
    }
    attr[value_offset..value_offset + value.len()].copy_from_slice(value);
    attr
}

/// A non-resident `$DATA` attribute (type 0x80). The data runs region
/// (between `data_runs_offset` and `attribute_length`) carries `runs`.
pub(super) fn non_resident_attribute(
    runs: &[u8],
    flags: u16,
    compression_unit_exponent: u8,
    data_size: u64,
    initialized_size: u64,
) -> Vec<u8> {
    let header = 64usize; // size_of NtfsNonResidentAttributeHeader (packed)
    let data_runs_offset = header;
    let attribute_length = data_runs_offset + runs.len();

    let mut attr = vec![0u8; attribute_length];
    attr[0..4].copy_from_slice(&NtfsAttributeType::Data.as_u32().to_le_bytes()); // ty
    attr[4..8].copy_from_slice(
        &u32::try_from(attribute_length)
            .expect("test value fits u32")
            .to_le_bytes(),
    ); // length
    attr[8] = 1; // is_non_resident = 1
    attr[9] = 0; // name_length
    attr[10..12].copy_from_slice(&0u16.to_le_bytes()); // name_offset
    attr[12..14].copy_from_slice(&flags.to_le_bytes()); // flags
    attr[14..16].copy_from_slice(&7u16.to_le_bytes()); // instance
    // lowest_vcn @16 (8), highest_vcn @24 (8): leave zero.
    attr[32..34].copy_from_slice(
        &u16::try_from(data_runs_offset)
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // data_runs_offset
    attr[34] = compression_unit_exponent; // compression_unit_exponent
    attr[40..48].copy_from_slice(&0u64.to_le_bytes()); // allocated_size
    attr[48..56].copy_from_slice(&data_size.to_le_bytes()); // data_size
    attr[56..64].copy_from_slice(&initialized_size.to_le_bytes()); // initialized_size
    attr[data_runs_offset..attribute_length].copy_from_slice(runs);
    attr
}

/// Construct an `Ntfs` plus a `NtfsFile` over the synthetic image.
/// The caller holds the returned tuple so the borrows stay alive.
pub(super) fn open(attr: &[u8]) -> (Ntfs, Cursor<Vec<u8>>) {
    let mut fs = make_image(attr);
    let ntfs = Ntfs::new(&mut fs).unwrap();
    (ntfs, fs)
}

pub(super) fn file<'n>(ntfs: &'n Ntfs, fs: &mut Cursor<Vec<u8>>) -> NtfsFile<'n> {
    NtfsFile::new(ntfs, fs, NonZeroU64::new(RECORD_POSITION).unwrap(), 0).unwrap()
}
