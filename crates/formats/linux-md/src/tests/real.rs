//! The arrays of `testdata/arrays.txt`, which `mdadm` made and the kernel
//! filled. Its script describes the file.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{BlockMap, Mapping};

use super::support::{len, locate, map_of, read, stripe};
use crate::{Level, MdError, Member, Role, Unsupported, Version, volumes};

const ARRAYS: &str = include_str!("../../testdata/arrays.txt");
const BLOCK: u64 = 4096;

#[derive(Default)]
struct Array {
    name: &'static str,
    images: Vec<Vec<u8>>,
    size: Option<u64>,
    /// A block of the volume, and the members and blocks that have it.
    data: Vec<(u64, Vec<(usize, u64)>)>,
    parity: Vec<u64>,
}

impl Array {
    fn members(&self) -> Vec<Member> {
        self.images
            .iter()
            .map(|image| read(image).expect("valid metadata").expect("a member"))
            .collect()
    }
}

fn number<T: core::str::FromStr<Err: core::fmt::Debug>>(text: &str) -> T {
    text.parse().expect("a number")
}

fn write_runs(image: &mut [u8], text: &str) {
    let (offset, runs) = text.split_once(' ').expect("bytes after the offset");
    let mut at: usize = number(offset);
    for run in runs.split(' ') {
        let (hex, count) = run.split_once('*').unwrap_or((run, "1"));
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("a byte"))
            .collect();
        for _ in 0..number::<usize>(count) {
            image[at..at + bytes.len()].copy_from_slice(&bytes);
            at += bytes.len();
        }
    }
}

fn arrays() -> impl Iterator<Item = (&'static str, &'static str)> {
    ARRAYS
        .split("array ")
        .skip(1)
        .map(|text| text.split_once('\n').expect("the lines of the array"))
}

fn parse((name, text): (&'static str, &'static str)) -> Array {
    let mut array = Array {
        name,
        ..Array::default()
    };
    for line in text.lines() {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "member" => array.images.push(vec![0; number(rest)]),
            "like" => {
                let [.., before, image] = array.images.as_mut_slice() else {
                    panic!("no member before");
                };
                let length = before.len().min(image.len());
                image[..length].copy_from_slice(&before[..length]);
            }
            "size" => array.size = Some(number(rest)),
            "data" => {
                for entry in rest.split(' ') {
                    let (block, places) = entry.split_once('=').expect("places");
                    let places = places
                        .split(',')
                        .map(|place| place.split_once(':').expect("a block"))
                        .map(|(member, block)| (number(member), number(block)))
                        .collect();
                    array.data.push((number(block), places));
                }
            }
            "parity" => array.parity = rest.split(' ').map(number).collect(),
            "end" => {}
            _ => {
                let text = line.strip_prefix('@').expect("bytes");
                write_runs(array.images.last_mut().expect("a member"), text);
            }
        }
    }
    array
}

fn array(name: &str) -> Array {
    parse(arrays().find(|array| array.0 == name).expect("the array"))
}

fn check_places(array: &Array, map: &BlockMap) {
    for (block, expected) in &array.data {
        let mut places: Vec<(usize, u64)> = locate(map, block * BLOCK)
            .iter()
            .map(|place| (place.member, place.offset / BLOCK))
            .collect();
        places.sort_unstable();
        assert_eq!(places, *expected, "{}: block {block}", array.name);
    }
    for (row, expected) in (0..).zip(&array.parity) {
        let mapping = &map.segments()[0].mapping;
        let parities = if matches!(mapping, Mapping::Parity { .. }) {
            1
        } else {
            2
        };
        let chunk = row * (len(mapping.columns()) - parities);
        assert_eq!(stripe(mapping, chunk).p, *expected, "{}", array.name);
    }
}

#[test]
fn the_kernel_puts_the_data_where_the_map_says() {
    let mut count = 0;
    for array in arrays().map(parse) {
        let Some(size) = array.size else {
            continue;
        };
        let map = map_of(&array.members());
        assert_eq!(map.length(), size, "{}", array.name);
        assert!(!array.data.is_empty(), "{}", array.name);
        check_places(&array, &map);
        count += 1;
    }
    assert_eq!(count, 31);
}

#[test]
fn the_order_of_the_members_has_no_effect() {
    let array = array("raid5-left-symmetric");
    let mut members = array.members();
    members.reverse();
    let map = map_of(&members);
    for (block, places) in &array.data {
        let (member, at) = places[0];
        let place = locate(&map, block * BLOCK)[0];
        assert_eq!((3 - place.member, place.offset / BLOCK), (member, at));
    }
}

#[test]
fn a_member_describes_its_array() {
    let members = array("raid5-right-asymmetric").members();
    let member = &members[1];
    assert_eq!(member.version(), Version::V1_1);
    assert_eq!(member.name(), "fixture:raid5-right-asymmetric");
    assert_eq!(member.level(), Level::Raid5);
    assert_eq!(member.role(), Role::Active(1));
    assert_eq!(member.raid_disks(), 4);
    assert_eq!(member.chunk_size(), 64 * 1024);
    assert_eq!(member.data_offset(), 1024 * 1024);
    assert_eq!(member.used_size(), 1536 * 1024);
    assert_eq!(member.synced(), None);
    assert!(member.device_id().is_some_and(|id| id != member.group()));
    assert_ne!(member.device_id(), members[0].device_id());
    assert!(member.created() > 1_700_000_000);

    let versions = ["raid1", "raid4", "old-raid5"].map(|name| array(name).members()[0].version());
    assert_eq!(versions, [Version::V1_0, Version::V1_2, Version::V0_90]);
}

#[test]
fn the_old_format_has_two_byte_orders() {
    for name in ["old-raid5", "old-swapped"] {
        let members = array(name).members();
        for (slot, member) in (0..).zip(&members) {
            assert_eq!(member.version(), Version::V0_90);
            assert_eq!(member.level(), Level::Raid5);
            assert_eq!(member.role(), Role::Active(slot));
            assert_eq!(member.chunk_size(), 64 * 1024);
            assert_eq!(member.used_size(), 960 * 1024);
            assert!((1..16).contains(&member.events()));
            assert_eq!(member.synced(), None);
        }
        let volumes = volumes(&members).expect("a volume");
        assert_eq!(volumes[0].map.length(), 2 * 960 * 1024);
        assert_eq!(volumes[0].name, "");
        // `mdadm` makes the last words of the identifier from the host name.
        assert!(volumes[0].id.ends_with(":c1f3cf51:f659bcf0"));
    }
}

/// The slots that have a member.
fn present(map: &BlockMap) -> Vec<bool> {
    let columns = map.segments()[0].mapping.columns();
    columns.iter().map(Option::is_some).collect()
}

#[test]
fn a_failed_member_is_missing_although_it_does_not_know() {
    let members = array("failed").members();
    let roles: Vec<Role> = members.iter().map(Member::role).collect();
    assert_eq!(
        roles,
        [
            Role::Active(0),
            Role::Active(1),
            Role::Active(2),
            Role::Spare
        ]
    );
    assert_eq!(present(&map_of(&members)), [true, false, true]);
}

#[test]
fn a_member_that_recovers_is_missing() {
    let members = array("recovering").members();
    assert_eq!(members[2].role(), Role::Recovering(2));
    assert_eq!(present(&map_of(&members)), [true, true, false]);
}

#[test]
fn a_journal_is_not_a_column() {
    let members = array("journal").members();
    assert_eq!(members[3].role(), Role::Journal);
    assert!(members.iter().all(Member::has_journal));
    assert_eq!(present(&map_of(&members)), [true; 3]);
}

#[test]
fn a_reshape_is_refused() {
    let members = array("reshaping").members();
    assert!(members.iter().all(Member::is_reshaping));
    assert!(matches!(
        volumes(&members),
        Err(MdError::Unsupported(Unsupported::Reshape))
    ));
}

#[test]
fn far_and_offset_copies_are_refused() {
    for (name, expected) in [("raid10-f2", 0x0201), ("raid10-o2", 0x1_0201)] {
        match volumes(&array(name).members()) {
            Err(MdError::Unsupported(Unsupported::Layout { level: 10, layout })) => {
                assert_eq!(layout, expected);
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn a_container_is_not_an_array() {
    let old = array("raid5-left-asymmetric");
    for name in ["ddf", "imsm"] {
        for mut image in array(name).images {
            assert!(read(&image).expect("no error").is_none(), "{name}");
            // An old superblock does not change this.
            image[4096..8192].copy_from_slice(&old.images[0][4096..8192]);
            assert!(read(&image).expect("no error").is_none(), "{name}");
        }
    }
}

#[test]
fn a_superblock_of_the_last_partition_is_not_one_of_the_disk() {
    let partition = &array("raid1").images[0];
    let mut disk = vec![0; 1024 * 1024];
    disk.extend_from_slice(partition);
    assert!(read(partition).expect("no error").is_some());
    assert!(read(&disk).expect("no error").is_none());
}

#[test]
fn the_identifier_has_the_form_of_mdadm() {
    let members = array("raid0").members();
    let id: String = volumes(&members).expect("a volume").remove(0).id;
    let words: Vec<&str> = id.split(':').collect();
    assert_eq!(words.len(), 4);
    assert!(words.iter().all(|word| word.len() == 8));
    let group = members[0].group();
    assert_eq!(
        u32::from_str_radix(words[0], 16),
        Ok(u32::from_be_bytes([group[0], group[1], group[2], group[3]]))
    );
}
