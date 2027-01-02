//! Synthetic physical volumes, and a small model of a reader.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{borrow::ToOwned, vec};
use core::fmt::Write as _;

use fsmnt_parser_core::block_map::{
    BlockMap, ManagedVolume, Mapping, ParityLayout, Place, SecondParity,
};

use crate::checksum::checksum;
use crate::io::Cursor;
use crate::{Member, Result, volumes};

pub(super) const KIB: u64 = 1024;
/// The first metadata area.
pub(super) const AREA: usize = 4096;
/// The extents start here, and have 64 KiB.
pub(super) const DATA: u64 = 128 * KIB;
pub(super) const EXTENT: u64 = 64 * KIB;
pub(super) const EXTENTS: u64 = 64;

/// Returns an identifier that ends with a number.
pub(super) fn id(kind: char, number: usize) -> String {
    format!("{kind}00000-0000-0000-0000-0000-0000-{number:06}")
}

/// A physical volume to write to an image.
pub(super) struct Disk {
    pub(super) number: usize,
    /// The text, and its offset in the metadata area.
    pub(super) text: Option<(String, usize)>,
    pub(super) area_size: usize,
}

impl Disk {
    pub(super) fn new(number: usize, text: &str) -> Self {
        Self {
            number,
            text: Some((text.to_owned(), 512)),
            area_size: 64 * 1024 - AREA,
        }
    }

    pub(super) fn image(&self) -> Vec<u8> {
        let mut image = vec![0; usize::try_from(DATA + EXTENTS * EXTENT).expect("a small image")];
        let label = &mut image[512..1024];
        label[..8].copy_from_slice(b"LABELONE");
        label[8..16].copy_from_slice(&1_u64.to_le_bytes());
        label[20..24].copy_from_slice(&32_u32.to_le_bytes());
        label[24..32].copy_from_slice(b"LVM2 001");
        label[32..64].copy_from_slice(id('p', self.number).replace('-', "").as_bytes());
        let size = DATA + EXTENTS * EXTENT;
        let mut fields = vec![size, DATA, 0, 0, 0];
        if self.text.is_some() {
            fields.extend([AREA as u64, self.area_size as u64]);
        }
        fields.extend([0, 0]);
        let mut at = 64;
        for field in fields {
            label[at..at + 8].copy_from_slice(&field.to_le_bytes());
            at += 8;
        }
        label[at..at + 4].copy_from_slice(&2_u32.to_le_bytes());
        label[at + 4..at + 8].copy_from_slice(&1_u32.to_le_bytes());
        seal_label(&mut image);

        if let Some((text, offset)) = &self.text {
            let area = &mut image[AREA..AREA + self.area_size];
            let bytes = text.as_bytes();
            let first = bytes.len().min(self.area_size - offset);
            area[*offset..offset + first].copy_from_slice(&bytes[..first]);
            area[512..512 + bytes.len() - first].copy_from_slice(&bytes[first..]);
            area[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
            area[20..24].copy_from_slice(&1_u32.to_le_bytes());
            for (at, field) in [AREA, self.area_size, *offset, bytes.len()]
                .iter()
                .enumerate()
            {
                let at = 24 + at * 8;
                area[at..at + 8].copy_from_slice(&(*field as u64).to_le_bytes());
            }
            area[56..60].copy_from_slice(&checksum(&[bytes]).to_le_bytes());
            seal_area(&mut image);
        }
        image
    }
}

/// Writes the checksum of the label again.
pub(super) fn seal_label(image: &mut [u8]) {
    let sum = checksum(&[&image[532..1024]]);
    image[528..532].copy_from_slice(&sum.to_le_bytes());
}

/// Writes the checksum of the area header again.
pub(super) fn seal_area(image: &mut [u8]) {
    let sum = checksum(&[&image[AREA + 4..AREA + 512]]);
    image[AREA..AREA + 4].copy_from_slice(&sum.to_le_bytes());
}

pub(super) fn read(image: Vec<u8>) -> Result<Option<Member>> {
    let length = image.len() as u64;
    Member::read(&mut Cursor::new(image), length, 512)
}

pub(super) fn member(number: usize, text: &str) -> Member {
    let member = read(Disk::new(number, text).image()).expect("a good member");
    member.expect("a member")
}

/// Returns the text of a group with `disks` physical volumes.
pub(super) fn group(sequence: u32, disks: usize, logical_volumes: &str) -> String {
    let mut physical_volumes = String::new();
    for disk in 0..disks {
        let id = id('p', disk);
        write!(
            physical_volumes,
            "pv{disk} {{\nid = \"{id}\"\ndevice = \"/dev/sd{disk}\"\n\
             status = [\"ALLOCATABLE\"]\nflags = []\ndev_size = 8448\n\
             pe_start = {}\npe_count = {EXTENTS}\n}}\n",
            DATA / 512
        )
        .expect("a string takes each write");
    }
    let id = id('g', 0);
    format!(
        "vg {{\nid = \"{id}\"\nseqno = {sequence}\nformat = \"lvm2\" # informational\n\
         status = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\nflags = []\n\
         extent_size = {}\nmax_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\n\
         physical_volumes {{\n{physical_volumes}}}\n\n\
         logical_volumes {{\n{logical_volumes}}}\n}}\n\
         # Generated by LVM2\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\n\
         description = \"\"\ncreation_host = \"host\"\ncreation_time = 1\n\0",
        EXTENT / 512
    )
}

/// Returns a logical volume. Each segment is its extents and its other fields.
pub(super) fn volume(name: &str, status: &str, segments: &[(u64, &str)]) -> String {
    let number: usize = name.bytes().map(usize::from).sum();
    let mut start = 0;
    let mut out = format!(
        "{name} {{\nid = \"{}\"\nstatus = [{status}]\nflags = []\nsegment_count = {}\n",
        id('v', number),
        segments.len()
    );
    for (index, (extents, fields)) in segments.iter().enumerate() {
        writeln!(
            out,
            "segment{} {{\nstart_extent = {start}\nextent_count = {extents}\n{fields}\n}}",
            index + 1
        )
        .expect("a string takes each write");
        start += extents;
    }
    out + "}\n"
}

pub(super) const VISIBLE: &str = r#""READ", "WRITE", "VISIBLE""#;
pub(super) const HIDDEN: &str = r#""READ", "WRITE""#;

/// Returns the fields of a segment that is one piece of a disk.
pub(super) fn linear(disk: usize, extent: u64) -> String {
    format!("type = \"striped\"\nstripe_count = 1\nstripes = [\n\"pv{disk}\", {extent}\n]")
}

/// Returns a RAID volume `r` and its images. Image `n` has `image` extents at the
/// extent `n` of disk `n`.
pub(super) fn raid(level: &str, extents: u64, images: usize, image: u64, more: &str) -> String {
    let names: Vec<_> = (0..images).map(|n| format!("\"r_rimage_{n}\"")).collect();
    let fields = format!(
        "type = \"{level}\"\ndevice_count = {images}\nregion_size = 128\n{more}\nraids = [{}]",
        names.join(", ")
    );
    let mut out = volume("r", VISIBLE, &[(extents, &fields)]);
    for disk in 0..images {
        let piece = linear(disk, disk as u64);
        out += &volume(&format!("r_rimage_{disk}"), HIDDEN, &[(image, &piece)]);
    }
    out
}

/// Maps the volumes of a group that all disks are there for.
pub(super) fn map(disks: usize, logical_volumes: &str) -> Vec<ManagedVolume> {
    volumes(&members(disks, logical_volumes)).expect("one group")
}

pub(super) fn members(disks: usize, logical_volumes: &str) -> Vec<Member> {
    let text = group(1, disks, logical_volumes);
    (0..disks).map(|disk| member(disk, &text)).collect()
}

/// The place of an extent on a disk. `None` if the disk does not have it.
pub(super) fn extent(member: usize, extent: u64) -> Option<Place> {
    (extent < EXTENTS).then(|| Place {
        member,
        offset: DATA + extent * EXTENT,
    })
}

/// The columns of a stripe: P, Q, and the data in order.
pub(super) struct Roles {
    pub(super) p: usize,
    pub(super) q: Option<usize>,
    pub(super) data: Vec<usize>,
}

/// Follows the documentation of [`ParityLayout`] and [`SecondParity`].
pub(super) fn roles(
    layout: ParityLayout,
    second: Option<SecondParity>,
    columns: usize,
    stripe: u64,
) -> Roles {
    use ParityLayout::{
        First, Last, LeftAsymmetric, LeftSymmetric, RightAsymmetric, RightSymmetric,
    };
    // With Q in the last column, the others are a RAID 5.
    let round = if second == Some(SecondParity::LastColumn) {
        columns - 1
    } else {
        columns
    };
    let step = usize::try_from(stripe % round as u64).expect("a column");
    let p = match layout {
        LeftAsymmetric | LeftSymmetric => round - 1 - step,
        RightAsymmetric | RightSymmetric => step,
        First => 0,
        Last if second == Some(SecondParity::AfterP) => round - 2,
        Last => round - 1,
    };
    let q = second.map(|second| match second {
        SecondParity::AfterP => (p + 1) % columns,
        SecondParity::BeforeP => (p + columns - 1) % columns,
        SecondParity::LastColumn => columns - 1,
    });
    let first = match layout {
        LeftSymmetric | RightSymmetric => p + 1,
        _ => 0,
    };
    let data = (0..round)
        .map(|column| (first + column) % round)
        .filter(|&column| column != p && Some(column) != q)
        .collect();
    Roles { p, q, data }
}

/// Returns each place of the byte at `offset` of a volume, without the parity.
pub(super) fn places(map: &BlockMap, offset: u64) -> Vec<Place> {
    let segment = map.segment_at(offset).expect("an offset in the volume");
    let offset = offset - segment.start;
    let columns = segment.mapping.columns();
    let place = |column: usize, offset: u64| {
        columns[column].map(|place| Place {
            offset: place.offset + offset,
            ..place
        })
    };
    let stripe = |chunk: u64, data: usize| {
        let number = offset / chunk;
        let index = usize::try_from(number % data as u64).expect("a column");
        let row = number / data as u64;
        (index, row, row * chunk + offset % chunk)
    };
    let found = match &segment.mapping {
        Mapping::Zero => vec![],
        Mapping::Linear(_) | Mapping::Mirrored(_) => (0..columns.len())
            .map(|column| place(column, offset))
            .collect(),
        Mapping::Striped { chunk, .. } => {
            let (index, _, offset) = stripe(*chunk, columns.len());
            vec![place(index, offset)]
        }
        Mapping::StripedCopies { chunk, copies, .. } => {
            let (index, _, offset) = stripe(*chunk, columns.len() / copies);
            let first = index * copies;
            (first..first + copies)
                .map(|column| place(column, offset))
                .collect()
        }
        Mapping::Parity {
            chunk,
            layout,
            first_stripe,
            ..
        } => {
            let (index, row, offset) = stripe(*chunk, columns.len() - 1);
            let roles = roles(*layout, None, columns.len(), first_stripe + row);
            vec![place(roles.data[index], offset)]
        }
        Mapping::DoubleParity {
            chunk,
            layout,
            second,
            first_stripe,
            ..
        } => {
            let (index, row, offset) = stripe(*chunk, columns.len() - 2);
            let roles = roles(*layout, Some(*second), columns.len(), first_stripe + row);
            vec![place(roles.data[index], offset)]
        }
    };
    found.into_iter().flatten().collect()
}

#[test]
fn identifiers_are_valid() {
    let uuid = crate::Uuid::parse(&id('p', 7)).expect("an identifier");
    assert_eq!(uuid.to_string(), id('p', 7));
}
