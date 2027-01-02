//! Checks against volume groups that lvm2 2.03.31 and Linux 6.6 made.
//!
//! `testdata/gen-fixtures.sh` makes the fixture and describes its lines.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use std::io::Read as _;

use fsmnt_parser_core::block_map::{Mapping, Syndrome};

use super::support::{places, read, roles};
use crate::{Member, NO_GROUP, UnsupportedReason, unsupported_volumes, volumes};

const SECTOR: u64 = 512;

#[derive(Default)]
struct Fixture {
    disks: Vec<Vec<u8>>,
    /// The disk and the sector on it that hold a sector of a volume.
    runs: BTreeMap<(String, u64), BTreeSet<(usize, u64)>>,
    /// The first bytes of chunks, by volume, image and chunk.
    images: BTreeMap<(String, usize, u64), Vec<u8>>,
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits = hex.as_bytes().as_chunks::<2>().0.iter();
    digits
        .map(|pair| {
            let pair = core::str::from_utf8(pair).expect("hex digits");
            u8::from_str_radix(pair, 16).expect("hex digits")
        })
        .collect()
}

fn fixture(group: &str) -> Fixture {
    let packed = include_bytes!("../../testdata/real.gz");
    let mut text = String::new();
    flate2::read::GzDecoder::new(packed.as_slice())
        .read_to_string(&mut text)
        .expect("the fixture is a gzip file");
    let mut out = Fixture::default();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields[1] != group {
            continue;
        }
        let number = |field: usize| fields[field].parse::<u64>().expect("a number");
        let index = |field: usize| usize::try_from(number(field)).expect("an index");
        match fields[0] {
            "disk" => out.disks.push(vec![0; index(3)]),
            "data" => {
                let data = bytes(fields[4]);
                out.disks[index(2)][index(3)..][..data.len()].copy_from_slice(&data);
            }
            "run" => {
                for sector in 0..number(6) {
                    out.runs
                        .entry((fields[2].to_string(), number(3) + sector))
                        .or_default()
                        .insert((index(4), number(5) + sector));
                }
            }
            "image" => {
                let key = (fields[2].to_string(), index(3), number(4));
                out.images.insert(key, bytes(fields[5]));
            }
            other => panic!("unknown line: {other}"),
        }
    }
    out
}

fn members(fixture: &Fixture) -> Vec<Member> {
    let disks = fixture.disks.iter();
    disks
        .map(|disk| read(disk.clone()).expect("no error").expect("a member"))
        .collect()
}

/// Checks each sector of the volumes with these names against the tags.
fn check_sectors(fixture: &Fixture, members: &[Member], group: &str, names: &[&str]) {
    let volumes = volumes(members).expect("one group");
    for name in names {
        let full = format!("{group}/{name}");
        let volume = volumes.iter().find(|volume| volume.name == full);
        let map = &volume.unwrap_or_else(|| panic!("{full} has no map")).map;
        for sector in 0..map.length() / SECTOR {
            let found: BTreeSet<_> = places(map, sector * SECTOR)
                .into_iter()
                .map(|place| (place.member, place.offset / SECTOR))
                .collect();
            let expected = &fixture.runs[&(name.to_string(), sector)];
            assert_eq!(&found, expected, "sector {sector} of {name}");
        }
        let recorded = fixture.runs.keys().filter(|(volume, _)| volume == name);
        assert_eq!(recorded.count() as u64, map.length() / SECTOR);
    }
}

const TYPES: [&str; 21] = [
    "linear",
    "striped",
    "mirror",
    "raid0",
    "raid0_meta",
    "raid1",
    "raid10",
    "raid4",
    "raid5_ls",
    "raid5_la",
    "raid5_rs",
    "raid5_ra",
    "raid5_n",
    "raid6_zr",
    "raid6_nr",
    "raid6_nc",
    "raid6_n_6",
    "raid6_ls_6",
    "raid6_la_6",
    "raid6_rs_6",
    "raid6_ra_6",
];

#[test]
fn each_type_is_where_the_kernel_puts_it() {
    let fixture = fixture("types");
    let members = members(&fixture);
    for (index, member) in members.iter().enumerate() {
        assert_eq!(
            member.group() == NO_GROUP,
            index >= 2,
            "only two have the text"
        );
        assert!(member.in_use() && members[0].lists(member));
    }
    check_sectors(&fixture, &members, "types", &TYPES);

    let all = volumes(&members).expect("one group");
    assert_eq!(all.len(), TYPES.len() + 2);
    let mapping = |name: &str| {
        let volume = all.iter().find(|volume| volume.name == name);
        volume.expect("a volume").map.segments()[0].mapping.clone()
    };
    assert_eq!(mapping("types/zero"), Mapping::Zero);
    assert_eq!(mapping("types/error"), Mapping::Linear(None));
    let unsupported = unsupported_volumes(&members).expect("one group");
    let unsupported: BTreeMap<_, _> = unsupported
        .iter()
        .map(|volume| (volume.name.as_str(), volume.reason))
        .collect();
    let expected = [
        ("types/pool", UnsupportedReason::Thin),
        ("types/snap", UnsupportedReason::Snapshot),
        ("types/thin", UnsupportedReason::Thin),
    ];
    assert_eq!(unsupported, BTreeMap::from(expected));
}

/// Multiplies by 2 in the field of RAID 6.
fn double(byte: u8) -> u8 {
    (byte << 1) ^ if byte & 0x80 == 0 { 0 } else { 0x1d }
}

#[test]
fn the_parity_is_where_the_kernel_puts_it() {
    let fixture = fixture("types");
    let members = members(&fixture);
    let volumes = volumes(&members).expect("one group");
    for name in TYPES
        .iter()
        .filter(|name| matches!(name.as_bytes()[4], b'4'..=b'6'))
    {
        let full = format!("types/{name}");
        let volume = volumes
            .iter()
            .find(|volume| volume.name == full)
            .expect("a volume");
        let mapping = &volume.map.segments()[0].mapping;
        let count = mapping.columns().len();
        let (layout, first_stripe, second) = match *mapping {
            Mapping::Parity {
                layout,
                first_stripe,
                ..
            } => (layout, first_stripe, None),
            Mapping::DoubleParity {
                layout,
                first_stripe,
                second,
                syndrome,
                ..
            } => (layout, first_stripe, Some((second, syndrome))),
            _ => panic!("{name} has no parity"),
        };
        for stripe in 0..5 {
            let image = |column: usize| &fixture.images[&(name.to_string(), column, stripe)];
            let roles = roles(
                layout,
                second.map(|(second, _)| second),
                count,
                first_stripe + stripe,
            );
            for at in 0..56 {
                let sum = roles
                    .data
                    .iter()
                    .fold(0, |sum, &column| sum ^ image(column)[at]);
                assert_eq!(image(roles.p)[at], sum, "P in stripe {stripe} of {name}");
                let Some(((_, syndrome), q)) = second.zip(roles.q) else {
                    continue;
                };
                // The columns in the order of their powers. A parity adds nothing.
                let powers: Vec<Option<usize>> = match syndrome {
                    Syndrome::ByColumn => (0..count)
                        .map(|column| roles.data.contains(&column).then_some(column))
                        .collect(),
                    Syndrome::AfterQ => (1..count)
                        .map(|step| (q + step) % count)
                        .filter(|&column| column != roles.p)
                        .map(Some)
                        .collect(),
                };
                let sum = powers.iter().rev().fold(0, |sum, column| {
                    double(sum) ^ column.map_or(0, |column| image(column)[at])
                });
                assert_eq!(image(q)[at], sum, "Q in stripe {stripe} of {name}");
            }
        }
    }
}

#[test]
fn a_disk_that_was_away_is_not_used() {
    let fixture = fixture("stale");
    let members = members(&fixture);
    let sequences: BTreeSet<_> = members
        .iter()
        .map(|member| member.volume_group().expect("a group").sequence())
        .collect();
    assert_eq!(
        sequences.len(),
        1,
        "only the superblocks know which disk is old"
    );
    let volumes = volumes(&members).expect("one group");
    for volume in &volumes {
        let columns = volume.map.segments()[0].mapping.columns();
        assert!(columns.iter().flatten().all(|place| place.member != 0));
        assert_eq!(columns.iter().filter(|column| column.is_none()).count(), 1);
    }
    check_sectors(&fixture, &members, "stale", &["raid1"]);
}
