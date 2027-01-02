//! Pools that the tests make from the description of the format.

use fsmnt_parser_core::block_map::{Mapping, ParityLayout};
use fsmnt_parser_core::io::ReadAt;
use nt_storage_spaces::{Copies, Feature, SpacesError, Structure};

use crate::support::log::{checkpoint, lengths, line, marker, slot, stripes};
use crate::support::pool::{Builder, KIB, MIB, content, guid, mirror, parity, simple};
use crate::support::record::{Column, DiskRecord, Extent, Geometry, Space, old_pool_record};
use crate::support::{check_content, open, size};

/// A pool with one virtual disk that is full of data.
fn full(disks: u32, geometry: Geometry, length: u64) -> (Builder, u32, Vec<u8>) {
    let mut pool = Builder::new(disks);
    let id = pool.add(geometry, length);
    let data = content(1, length);
    pool.write(id, 0, &data);
    (pool, id, data)
}

#[test]
fn simple_and_mirrored_disks() {
    for (disks, geometry, lost) in [
        (1, simple(1, 64 * KIB), 0),
        (3, simple(3, 64 * KIB), 0),
        (4, simple(3, 256 * KIB), 0),
        (2, mirror(2, 1, 64 * KIB), 1),
        (4, mirror(2, 2, 64 * KIB), 1),
        (5, mirror(3, 1, 256 * KIB), 2),
        (6, mirror(3, 2, 16 * KIB), 2),
    ] {
        let length = geometry.allocation * u64::from(geometry.columns) * 3;
        let (pool, _, data) = full(disks, geometry, length);
        let opened = open(&pool.finish());
        check_content(&opened.assemble(0, &[]), &data);
        // Two lost disks are more than a pool of less than five disks can have.
        for first in 0..size(disks) {
            if lost >= 1 && disks > 2 || disks == 2 {
                check_content(&opened.assemble(0, &[first]), &data);
            }
            if lost == 2 && disks > 4 && first > 0 {
                check_content(&opened.assemble(0, &[0, first]), &data);
            }
        }
    }
}

#[test]
fn the_volume_has_its_names_and_its_shape() {
    let mut pool = Builder::new(4);
    let id = pool.add(mirror(2, 2, 64 * KIB), 8 * MIB);
    let opened = open(&pool.finish());
    let volume = opened.volume();
    assert_eq!(volume.name, format!("Pöol/Disk {id}"));
    assert_eq!(volume.id, "50102030-4152-6374-8596-a7b800000006");
    let segments = volume.map.segments();
    assert_eq!(segments.len(), 2);
    assert_eq!((segments[1].start, segments[1].length), (4 * MIB, 4 * MIB));
    assert!(matches!(
        segments[0].mapping,
        Mapping::StripedCopies {
            chunk: 0x1_0000,
            copies: 2,
            ..
        }
    ));
    let member = &opened.members[1];
    assert_eq!(member.pool(), guid(0xF0, 1));
    assert_eq!(member.pool_name(), Some("Pöol"));
    assert_eq!(member.sequence(), Some(9));
    assert!(member.database_error().is_none());
    assert_eq!(member.disks().count(), 4);
    let space = member.spaces().next().expect("a virtual disk");
    assert_eq!((space.columns, space.copies, space.length), (2, 2, 8 * MIB));
}

#[test]
fn a_part_without_extents_is_zero_only_in_a_thin_disk() {
    for geometry in [simple(2, 64 * KIB), mirror(2, 1, 64 * KIB)] {
        let mut pool = Builder::new(3);
        let row = geometry.allocation * u64::from(geometry.columns);
        let length = 5 * row;
        let thin = Geometry {
            thin: true,
            ..geometry
        };
        let id = pool.add(thin, length);
        pool.allocate(id, false, row, row);
        pool.allocate(id, false, 4 * row, row);
        let data = content(2, 2 * row);
        let (first, last) = data.split_at(size(row));
        pool.write(id, row, first);
        pool.write(id, 4 * row, last);
        let mut expected = vec![0; size(length)];
        expected[size(row)..][..size(row)].copy_from_slice(first);
        expected[4 * size(row)..].copy_from_slice(last);

        pool.find(id).geometry.thin = false;
        let refused = open(&pool.store_disks()).refused();
        assert!(
            matches!(
                refused,
                SpacesError::Malformed {
                    structure: Structure::Space,
                    ..
                }
            ),
            "{refused:?}"
        );
        pool.find(id).geometry.thin = true;
        let opened = open(&pool.finish());
        // The rows two and three are one segment.
        assert_eq!(opened.volume().map.segments().len(), 4);
        check_content(&opened.assemble(0, &[]), &expected);
    }
}

/// A parity of `rows` extents for each column, where only the stripes from 3 to 20
/// of each row have data.
fn part_of_parity(disks: u32, columns: u32, rows: u64) -> (Builder, u32, Vec<u8>) {
    let geometry = parity(columns, 64 * KIB);
    let stripe = 64 * KIB * (columns - 1);
    let row = geometry.allocation * u64::from(columns - 1);
    let mut pool = Builder::new(disks);
    let id = pool.add(geometry, rows * row);
    let mut expected = vec![0; size(rows * row)];
    let mut changes = Vec::new();
    for (index, seed) in (0..rows).zip(3..) {
        let start = index * row + 3 * u64::from(stripe);
        let data = content(seed, 17 * u64::from(stripe));
        pool.write(id, start, &data);
        expected[size(start)..][..data.len()].copy_from_slice(&data);
        let valid: Vec<bool> = (0..32).map(|number| (3..20).contains(&number)).collect();
        changes.push(stripes(index * row, 2, &lengths(&valid)));
    }
    pool.add_valid_data(id, (row, stripe), &changes);
    (pool, id, expected)
}

#[test]
fn a_parity_has_its_data_without_any_disk() {
    for (disks, columns) in [(3, 3), (4, 4), (6, 5)] {
        let (pool, _, expected) = part_of_parity(disks, columns, 3);
        let opened = open(&pool.finish());
        check_content(&opened.assemble(0, &[]), &expected);
        for missing in 0..size(disks) {
            check_content(&opened.assemble(0, &[missing]), &expected);
        }
    }
}

#[test]
fn valid_stripes_in_each_encoding() {
    let mut pool = Builder::new(3);
    let geometry = parity(3, 64 * KIB);
    let (row, stripe) = (2 * geometry.allocation, 128 * KIB);
    let id = pool.add(geometry, 3 * row);
    let data = content(1, 3 * row);
    pool.write(id, 0, &data);
    // The first row has a later change, the second one has bits, and the third one is
    // full.
    let first: Vec<bool> = (0..32).map(|number| number < 7).collect();
    pool.add_valid_data(
        id,
        (row, stripe),
        &[
            stripes(0, 3, &[]),
            stripes(row, 1, &[0b1000_0001, 0, 0xFF, 1]),
            stripes(2 * row, 3, &[]),
            stripes(0, 2, &lengths(&first)),
        ],
    );
    let mut expected = data;
    let is_valid = |number: usize| match number {
        0..32 => number < 7,
        32..64 => matches!(number - 32, 0 | 7 | 16..=24),
        _ => true,
    };
    for (number, stripe) in expected.chunks_mut(size(stripe)).enumerate() {
        if !is_valid(number) {
            stripe.fill(0);
        }
    }
    let opened = open(&pool.finish());
    check_content(&opened.assemble(0, &[]), &expected);
}

/// The bytes of a line of a cache over a parity of three columns.
const LINE: u32 = 128 * KIB;

/// A mirror tells whether its copies can be different after a crash.
#[test]
fn written_regions_of_a_mirror() {
    let copies = |regions: Option<&[u64]>, damage: bool| {
        let (mut pool, id, data) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
        if let Some(regions) = regions {
            let hidden = pool.add_dirty_regions(id, 7, regions);
            if damage {
                // The other table is good, but it is older.
                pool.write(hidden, 2 * MIB - 0x2000 + 0x10, &[9]);
            }
        }
        let opened = open(&pool.finish());
        check_content(&opened.assemble(0, &[]), &data);
        opened.volumes().expect("a good pool")[0].copies
    };
    assert_eq!(copies(Some(&[]), false), Copies::Same);
    assert_eq!(copies(Some(&[0, 3]), false), Copies::Written { regions: 2 });
    assert_eq!(copies(Some(&[0, 3]), true), Copies::Unknown);
    assert_eq!(copies(None, false), Copies::Unknown);
}

fn cached(sectors: u32) -> Vec<bool> {
    // The start of the second chunk is not in the cache.
    let count = size(LINE / sectors);
    (0..count)
        .map(|index| index < 5 || index > count / 2 + 9)
        .collect()
}

/// Writes the valid sectors of a line, and old bytes to the others.
fn fill_line(
    pool: &mut Builder,
    cache: u32,
    (offset, number): (u64, u32),
    valid: &[bool],
    seed: u8,
    expected: &mut [u8],
) {
    let data = content(seed, u64::from(LINE));
    let sector = size(LINE) / valid.len();
    let mut bytes = vec![0xDD; size(LINE)];
    for (index, _) in valid.iter().enumerate().filter(|(_, valid)| **valid) {
        let range = index * sector..(index + 1) * sector;
        bytes[range.clone()].copy_from_slice(&data[range.clone()]);
        expected[size(offset)..][range.clone()].copy_from_slice(&data[range]);
    }
    let place = crate::support::log::LINES + u64::from(number * LINE);
    pool.write(cache, place, &bytes);
}

#[test]
fn a_cache_has_newer_data_than_a_parity() {
    for sector in [512, 4096] {
        let mut pool = Builder::with_sectors(4, sector);
        let geometry = parity(3, 64 * KIB);
        let row = 2 * geometry.allocation;
        let id = pool.add(geometry, 2 * row);
        let data = content(1, row);
        pool.write(id, 0, &data);
        let mut expected = data;
        expected.resize(2 * size(row), 0);
        pool.add_valid_data(id, (row, LINE), &[stripes(0, 3, &[])]);
        // The chunks of the cache are not the ones of the virtual disk.
        let cache = pool.add_cache(id, mirror(2, 2, 32 * KIB), LINE);
        let owner = pool.find(id).guid;
        let some = cached(sector);
        let all = vec![true; some.len()];
        let last = 2 * row - u64::from(LINE);
        // A line in a stripe with data, one in a stripe without, and a free one.
        fill_line(
            &mut pool,
            cache,
            (u64::from(LINE), 3),
            &some,
            5,
            &mut expected,
        );
        fill_line(&mut pool, cache, (last, 0), &some, 6, &mut expected);
        fill_line(
            &mut pool,
            cache,
            (8 * u64::from(LINE), 1),
            &all,
            7,
            &mut expected,
        );
        let first = slot(
            owner,
            2,
            &[
                line(8 * u64::from(LINE), 1, 2, &lengths(&some)),
                line(3 * u64::from(LINE), 5, 3, &[]),
                line(u64::from(LINE), 3, 2, &lengths(&some)),
            ],
        );
        let second = slot(
            owner,
            3,
            &[
                line(3 * u64::from(LINE), u32::MAX, 0, &[]),
                line(8 * u64::from(LINE), 1, 3, &[]),
                line(last, 0, 2, &lengths(&some)),
                // The parity of a stripe, which is not data of the virtual disk.
                line(u64::from(LINE) | 1 << 63, 6, 3, &[]),
            ],
        );
        pool.write_slot(cache, 1, &first);
        pool.write_slot(cache, 2, &second);
        let opened = open(&pool.finish());
        check_content(&opened.assemble(0, &[]), &expected);
        for missing in 0..4 {
            check_content(&opened.assemble(0, &[missing]), &expected);
        }
    }
}

#[test]
fn a_log_continues_after_its_newest_checkpoint() {
    use crate::support::log::{CHECKPOINT, CHECKPOINTS, SLOT_COUNT};
    let (mut pool, id, mut expected) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
    let line_length = 64 * KIB;
    let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), line_length);
    let owner = pool.find(id).guid;
    let data = content(9, u64::from(line_length));
    for number in [2_u32, 4, 7] {
        let place = crate::support::log::LINES + u64::from(number * line_length);
        pool.write(cache, place, &data);
    }
    let offset = |index: u32| u64::from(index * line_length);
    // The older checkpoint and the older slots do not count.
    let older = checkpoint(owner, 20, 3, &[line(offset(30), 9, 3, &[])]);
    let newer = checkpoint(
        owner,
        40,
        SLOT_COUNT - 1,
        &[line(offset(1), 2, 3, &[]), line(offset(5), 3, 3, &[])],
    );
    pool.write(cache, CHECKPOINTS, &older);
    pool.write(cache, CHECKPOINTS + u64::from(CHECKPOINT), &newer);
    for number in 1..u64::from(SLOT_COUNT) - 1 {
        pool.write_slot(cache, number, &slot(owner, 20 + number, &[]));
    }
    // The ring goes round: the last slot and then the first one.
    let last = slot(owner, 41, &[line(offset(3), 4, 3, &[])]);
    let first = slot(
        owner,
        43,
        &[
            line(offset(5), u32::MAX, 0, &[]),
            line(offset(40), 7, 3, &[]),
        ],
    );
    pool.write_slot(cache, u64::from(SLOT_COUNT) - 1, &last);
    pool.write_slot(cache, 0, &first);
    for index in [1, 3, 40] {
        expected[size(offset(index))..][..size(line_length)].copy_from_slice(&data);
    }
    let opened = open(&pool.finish());
    check_content(&opened.assemble(0, &[]), &expected);

    // A slot with a newer number after an old one: changes are missing between them.
    let (mut pool, id, _) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
    let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), line_length);
    let owner = pool.find(id).guid;
    pool.write_slot(cache, 2, &slot(owner, 5, &[]));
    assert!(is_malformed(
        &open(&pool.finish()).refused(),
        Structure::Cache
    ));
}

fn is_malformed(error: &SpacesError, wanted: Structure) -> bool {
    matches!(error, SpacesError::Malformed { structure, .. } if *structure == wanted)
}

#[test]
fn the_newest_copy_of_a_log_counts() {
    let (mut pool, id, mut expected) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
    let line_length = 64 * KIB;
    let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), line_length);
    let owner = pool.find(id).guid;
    let data = content(9, u64::from(line_length));
    pool.write(cache, crate::support::log::LINES, &data);
    // A crash came after the first copy.
    let tier = pool.tiers.last().expect("the tier of the cache").id;
    let (disk, place) = pool.places(tier, true, 0, 0)[1];
    let newer = slot(owner, 2, &[line(0, 0, 3, &[])]);
    let slots = crate::support::log::SLOTS + crate::support::log::SLOT as u64;
    pool.media[disk].write(place + slots, &newer);
    expected[..size(line_length)].copy_from_slice(&data);
    let opened = open(&pool.finish());
    check_content(&opened.assemble(0, &[]), &expected);
}

#[test]
fn a_damaged_log_is_refused() {
    let build = |change: &dyn Fn(&mut Builder, u32, [u8; 16])| {
        let (mut pool, id, _) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
        let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), 64 * KIB);
        let owner = pool.find(id).guid;
        change(&mut pool, cache, owner);
        open(&pool.finish()).refused()
    };
    let error = build(&|pool, cache, owner| {
        let mut slot = slot(owner, 2, &[]);
        slot[0x100] = 1;
        pool.write_slot(cache, 1, &slot);
    });
    assert!(matches!(error, SpacesError::Checksum(Structure::Cache)));
    let error = build(&|pool, cache, _| pool.write_slot(cache, 0, &[0; 4096]));
    assert!(is_malformed(&error, Structure::Cache), "{error:?}");
    let error = build(&|pool, cache, _| pool.write(cache, 0, &[0; 96]));
    assert!(matches!(error, SpacesError::Missing(Structure::Cache)));
    for changes in [
        // Lengths that are not the ones of the line, and a data length of the slot.
        vec![line(0, 0, 2, &lengths(&[true; 127]))],
        vec![line(0, 0, 2, &[0, 0x80])],
        vec![line(0, 0, 1, &[1; 15])],
        vec![line(0, 0, 0, &[])],
        // An offset inside a line, after the end, and a line after the last one.
        vec![line(512, 0, 3, &[])],
        vec![line(4 * MIB, 0, 3, &[])],
        vec![line(0, 16, 3, &[])],
        // One line for two offsets, and two lines for one offset.
        vec![line(0, 0, 3, &[]), line(0x1_0000, 0, 3, &[])],
        vec![line(0, 0, 3, &[]), line(0, 1, 3, &[])],
        // A parity without data.
        vec![line(1 << 63, 0, 3, &[])],
    ] {
        let error = build(&|pool, cache, owner| {
            pool.write_slot(cache, 1, &slot(owner, 2, &changes));
        });
        assert!(is_malformed(&error, Structure::Cache), "{changes:?}");
    }
}

#[test]
fn a_log_of_an_older_virtual_disk_does_not_count() {
    let (mut pool, id, expected) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
    let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), 64 * KIB);
    let other = guid(0x50, 99);
    pool.write_slot(cache, 1, &slot(other, 50, &[line(0, 0, 3, &[])]));
    pool.write_slot(cache, 2, &marker(other, 51));
    let place = crate::support::log::CHECKPOINTS;
    pool.write(
        cache,
        place,
        &checkpoint(other, 60, 0, &[line(0, 0, 3, &[])]),
    );
    let opened = open(&pool.finish());
    check_content(&opened.assemble(0, &[]), &expected);
}

#[test]
fn a_column_with_old_data_is_not_read() {
    type Change = fn(&mut Builder, u32);
    let states: [Change; 3] = [
        |pool, id| {
            let state = Column {
                offset: 2 * MIB,
                number: 0,
                copy: 0,
                state: 3,
            };
            pool.states.insert(id, vec![state]);
        },
        |pool, id| pool.extents_of(id)[2].flags |= Extent::NOT_COMPLETE,
        |pool, id| pool.extents_of(id)[2].replacement = 2,
    ];
    for change in states {
        let (mut pool, id, expected) = full(3, mirror(2, 1, 64 * KIB), 6 * MIB);
        change(&mut pool, id);
        let (disk, place) = pool.places(id, false, 2 * MIB, 0)[0];
        pool.media[disk].write(place, &content(8, 2 * MIB));
        let other = pool.places(id, false, 2 * MIB, 0)[1].0;
        let opened = open(&pool.finish());
        check_content(&opened.assemble(0, &[]), &expected);
        // The good copy is missing. The old one must not replace it.
        let volume = opened.assemble(0, &[other]);
        let mut buffer = [0; 512];
        volume
            .read_exact_at(2 * MIB, &mut buffer)
            .expect_err("the data is lost");
        volume
            .read_exact_at(0, &mut buffer)
            .expect("only one extent has old data");
    }
}

#[test]
fn a_column_can_move_to_another_disk() {
    let (mut pool, id, expected) = part_of_parity(4, 3, 2);
    // Windows gives the next number to the new copy.
    for extent in pool.extents_of(id) {
        if extent.column == 1 {
            extent.copy = 1;
        }
    }
    let opened = open(&pool.finish());
    check_content(&opened.assemble(0, &[]), &expected);
}

#[test]
fn tiers_have_their_own_layout() {
    let mut pool = Builder::new(5);
    let fast = Geometry {
        allocation: 4 * MIB,
        ..mirror(2, 1, 64 * KIB)
    };
    let slow = parity(3, 64 * KIB);
    let id = pool.add(
        Geometry {
            thin: true,
            ..fast.clone()
        },
        20 * MIB,
    );
    pool.find(id).geometry.thin = false;
    let fast = pool.add_tier(id, fast, 0, 8 * MIB);
    let slow = pool.add_tier(id, slow, 8 * MIB, 12 * MIB);
    // A template belongs to no virtual disk.
    pool.add_template();
    let expected = content(4, 20 * MIB);
    pool.write(id, 0, &expected);
    let all = |index: u64| stripes(8 * MIB + index * 4 * MIB, 3, &[]);
    pool.add_valid_data(id, (4 * MIB, 128 * KIB), &[all(0), all(1), all(2)]);
    let disks = pool.store_disks();
    let opened = open(&disks);
    check_content(&opened.assemble(0, &[]), &expected);
    check_content(&opened.assemble(0, &[3]), &expected);
    let volume = opened.volume();
    assert!(matches!(
        volume.map.segments()[0].mapping,
        Mapping::Mirrored(_)
    ));
    assert!(matches!(
        volume.map.segments()[2].mapping,
        Mapping::Parity {
            layout: ParityLayout::LeftSymmetric,
            first_stripe: 0,
            ..
        }
    ));

    for (tier, range) in [
        (slow, (8 * MIB, 8 * MIB)),
        (slow, (12 * MIB, 8 * MIB)),
        (fast, (0, 12 * MIB)),
    ] {
        let mut tiers = pool.tiers.iter_mut();
        let tier = tiers.find(|other| other.id == tier).expect("a tier");
        let old = std::mem::replace(&mut tier.ranges, vec![range]);
        let refused = open(&pool.store_disks()).refused();
        assert!(is_malformed(&refused, Structure::Tier), "{range:?}");
        let mut tiers = pool.tiers.iter_mut();
        tiers
            .find(|other| other.ranges == [range])
            .expect("a tier")
            .ranges = old;
    }
}

#[test]
fn features_without_proof_are_refused() {
    type Change = fn(&mut Space);
    let change = |geometry: Geometry, change: Change| {
        let mut pool = Builder::new(5);
        let id = pool.add(geometry, 4 * MIB);
        change(pool.find(id));
        match open(&pool.finish()).refused() {
            SpacesError::Unsupported(feature) => feature,
            error => panic!("another error: {error:?}"),
        }
    };
    let single = || parity(3, 64 * KIB);
    for (geometry, edit, expected) in [
        (
            single(),
            (|_| {}) as Change,
            Feature::ParityWithoutValidData,
        ),
        (
            single(),
            |space| space.geometry.tolerance = 2,
            Feature::DoubleParity,
        ),
        (
            single(),
            |space| space.geometry.groups = 2,
            Feature::DoubleParity,
        ),
        (
            single(),
            |space| space.geometry.fault_domain = 2,
            Feature::EnclosureParity,
        ),
        (
            mirror(2, 2, 64 * KIB),
            |space| space.geometry.nested_fault_domain = 1,
            Feature::NestedMirror,
        ),
        (
            simple(1, 64 * KIB),
            |space| space.write_cache = 1,
            Feature::UnknownCache,
        ),
        (
            simple(1, 64 * KIB),
            |space| space.read_cache = 1,
            Feature::ReadCache,
        ),
        (
            simple(1, 64 * KIB),
            |space| space.source = 1,
            Feature::Snapshot,
        ),
        (
            simple(1, 64 * KIB),
            |space| space.parent = 1,
            Feature::Snapshot,
        ),
    ] {
        assert_eq!(change(geometry, edit), expected);
    }
    for (usage, cache, expected) in [
        (3, 1, Some(Feature::Journal)),
        // Without a cache, this is only the table of the dirty regions.
        (3, 0, None),
        (4, 0, Some(Feature::ReadCache)),
        (5, 0, Some(Feature::Journal)),
        (6, 0, None),
        (7, 0, Some(Feature::HiddenDisk(7))),
        (8, 0, Some(Feature::Snapshot)),
    ] {
        let (mut pool, id, _) = full(2, mirror(2, 1, 64 * KIB), 4 * MIB);
        pool.add_hidden(id, usage, mirror(2, 1, 64 * KIB), 2 * MIB);
        pool.find(id).write_cache = cache;
        let opened = open(&pool.finish());
        match expected {
            None => assert_eq!(opened.volume().map.length(), 4 * MIB),
            Some(expected) => assert!(
                matches!(opened.refused(), SpacesError::Unsupported(feature) if feature == expected)
            ),
        }
    }
}

/// A pool of Windows Server 2012 R2 counts in units of 256 MiB, and counts the copies
/// as columns.
#[test]
fn old_records_count_in_other_units() {
    const UNIT: u64 = 1 << 28;
    let mut pool = Builder::with_space(4, 4096, 4 * UNIT);
    let geometry = Geometry {
        allocation: UNIT,
        ..mirror(2, 2, 256 * KIB)
    };
    let id = pool.add(geometry, 2 * UNIT);
    let places = (0..2).flat_map(|column| pool.places(id, false, 0, column));
    let disks: Vec<usize> = places.map(|(disk, _)| disk).collect();
    // The disk for the states has one unit, and the virtual disk is after it.
    pool.spaces[0].length = UNIT;
    pool.spaces[0].geometry.allocation = UNIT;
    for extent in &mut pool.extents {
        extent.length = 1;
        extent.place = u64::from(extent.owner == id);
    }
    let mut store = pool.store();
    store.records = vec![old_pool_record(pool.pool)];
    let records = pool.disks.iter().map(DiskRecord::old_record);
    store.records.extend(records);
    let records = pool.spaces.iter().map(Space::old_record);
    store.records.extend(records);
    store
        .records
        .extend(pool.extents.iter().map(Extent::record));
    let opened = open(&pool.finish_with(|_| Some(store.clone())));
    let volume = opened.volume();
    assert_eq!(volume.name, format!("Old/Disk {id}"));
    assert_eq!(volume.map.length(), 2 * UNIT);
    let Mapping::StripedCopies {
        copies: 2, columns, ..
    } = &volume.map.segments()[0].mapping
    else {
        panic!("another mapping: {volume:?}");
    };
    let found = columns.iter().flatten().map(|place| place.member);
    assert_eq!(found.collect::<Vec<_>>(), disks);
    let sector_size = nt_storage_spaces::sector_size(&opened.without(&[]));
    assert_eq!(sector_size.expect("a good pool"), Some(4096));
}

#[test]
fn impossible_extents_are_refused() {
    type Change = fn(&mut Vec<Extent>);
    for (change, structure) in [
        (
            (|extents| extents.truncate(extents.len() - 1)) as Change,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").offset += 1,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").length = 1,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").column = 7,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").disk = 77,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").place = 1 << 60,
            Structure::Extent,
        ),
        (
            |extents| extents.last_mut().expect("an extent").place = 1023,
            Structure::Extent,
        ),
    ] {
        let (mut pool, _, _) = full(4, simple(3, 64 * KIB), 12 * MIB);
        change(&mut pool.extents);
        let refused = open(&pool.finish()).refused();
        assert!(is_malformed(&refused, structure), "{refused:?}");
    }
    let (mut pool, _, _) = full(4, simple(3, 64 * KIB), 12 * MIB);
    pool.extents.last_mut().expect("an extent").flags = 8;
    assert!(matches!(
        open(&pool.finish()).refused(),
        SpacesError::Unsupported(Feature::ExtentFlags(8))
    ));
    // Two extents with the same slab make the whole pool wrong.
    let (mut pool, _, _) = full(4, simple(3, 64 * KIB), 12 * MIB);
    pool.extents.last_mut().expect("an extent").place = 0;
    let error = open(&pool.finish()).volumes().expect_err("a wrong pool");
    assert!(is_malformed(&error, Structure::Extent), "{error:?}");
}
