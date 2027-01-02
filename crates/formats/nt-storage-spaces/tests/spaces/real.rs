//! Pools of Windows 11 (pool versions 28 and 29), with the extents that Windows
//! listed for them. `testdata/gen-fixtures.sh` gets the files.

use std::collections::BTreeSet;
use std::path::Path;

use fsmnt_device::ManagedVolume;
use fsmnt_parser_core::block_map::{Mapping, Segment};
use fsmnt_parser_core::io::ReadAt;
use nt_storage_spaces::{
    Copies, Feature, SpacesError, UnsupportedVolume, VirtualDisk, unsupported_volumes, volumes,
};
use serde_json::Value;

use crate::support::Opened;
use crate::support::fixture::{Fixture, SLAB, pools};

/// Where Windows says that an extent is: the offset in the virtual disk, the column,
/// the disk and the offset on it.
type Extents = BTreeSet<(u64, u64, usize, u64)>;

fn field(value: &Value, name: &str) -> u64 {
    value[name].as_u64().expect("a number")
}

/// The extents of one virtual disk that have all their data.
fn listed(fixture: &Fixture, space: &Value) -> Extents {
    let disks = fixture.manifest["disks"].as_array().expect("the disks");
    let extents = space["extents"].as_array().expect("the extents").iter();
    extents
        .filter(|extent| extent["status"] == "Active")
        .filter_map(|extent| {
            let id = &extent["disk_unique_id"];
            // A disk that left the pool has no file.
            let disk = disks.iter().position(|disk| disk["unique_id"] == *id)?;
            Some((
                field(extent, "virtual_offset"),
                field(extent, "column"),
                disk,
                fixture.place(disk, field(extent, "physical_offset")),
            ))
        })
        .collect()
}

/// The extents of a map.
fn mapped(volume: &ManagedVolume, disks: &[usize]) -> Extents {
    let of_segment = |segment: &Segment| {
        let copies = match &segment.mapping {
            Mapping::Mirrored(columns) => columns.len(),
            Mapping::StripedCopies { copies, .. } => *copies,
            _ => 1,
        };
        let start = segment.start;
        let places = segment.mapping.columns().iter().enumerate();
        let extents: Vec<_> = places
            .filter_map(|(index, place)| {
                let place = (*place)?;
                let column = (index / copies) as u64;
                Some((start, column, disks[place.member], place.offset))
            })
            .collect();
        extents
    };
    volume.map.segments().iter().flat_map(of_segment).collect()
}

/// A dual parity has no map, because the block map cannot describe its code.
fn check_refused(name: &str, refused: &[UnsupportedVolume]) {
    for volume in refused {
        assert!(
            matches!(
                volume.error,
                SpacesError::Unsupported(Feature::DoubleParity)
            ),
            "{name}: {}: {}",
            volume.name,
            volume.error
        );
    }
}

fn all(opened: &Opened, name: &str) -> (Vec<VirtualDisk>, Vec<UnsupportedVolume>) {
    let disks = opened.without(&[]);
    let refused = unsupported_volumes(&disks).unwrap_or_else(|error| panic!("{name}: {error}"));
    check_refused(name, &refused);
    let found = match volumes(&disks) {
        Ok(found) => found,
        Err(SpacesError::Unsupported(Feature::DoubleParity)) => Vec::new(),
        Err(error) => panic!("{name}: {error}"),
    };
    (found, refused)
}

/// Each extent of each map is one that Windows listed, and no other one is missing.
#[test]
fn the_extents_are_the_ones_of_windows() {
    let Some(pools) = pools("fixtures") else {
        return;
    };
    let (mut checked, mut alone) = (0, 0);
    for directory in &pools {
        let mut fixture = Fixture::read(directory);
        fixture.add_states();
        fixture.reset_logs();
        let name = fixture.name.clone();
        let mut spaces = vec![fixture.manifest["space"].clone()];
        spaces[0]["extents"] = fixture.manifest["extents"].clone();
        if let Some(others) = fixture.manifest["extra_spaces"].as_array() {
            spaces.extend(others.iter().cloned());
        }
        let spaces: Vec<_> = spaces
            .iter()
            .filter(|space| space["extents"].is_array())
            .map(|space| {
                let is_alone = space["resiliency"] == "Simple" && space["write_cache"] == 0;
                let extents = listed(&fixture, space);
                (
                    space["name"].clone(),
                    extents,
                    field(space, "size"),
                    is_alone,
                )
            })
            .collect();
        let (opened, disks) = fixture.open();
        let (found, refused) = all(&opened, &name);
        for (space, windows, length, is_alone) in spaces {
            let end = format!("/{}", space.as_str().expect("a name"));
            let mut volumes = found.iter().map(|disk| &disk.volume);
            let Some(volume) = volumes.find(|volume| volume.name.ends_with(&end)) else {
                let is_refused = refused.iter().any(|volume| volume.name.ends_with(&end));
                assert!(is_refused, "{name}: {end}");
                continue;
            };
            assert_eq!(volume.map.length(), length, "{name}");
            if windows.is_empty() {
                // Windows lists nothing for a virtual disk that a user detached.
                assert_eq!(name, "spstates of fixtures");
                continue;
            }
            // Neighbors of one column are one segment of the map.
            let mut expected = windows.clone();
            expected.retain(|&(offset, column, disk, place)| {
                let is_later = volume.map.segment_at(offset).is_some_and(|segment| {
                    let before = offset - segment.start;
                    before != 0 && windows.contains(&(segment.start, column, disk, place - before))
                });
                !is_later
            });
            let extents = mapped(volume, &disks);
            assert!(
                extents.is_subset(&expected),
                "{name}: {extents:x?} {expected:x?}"
            );
            let segments = volume.map.segments().iter();
            let mut places = segments.flat_map(|segment| segment.mapping.columns());
            assert!(places.all(Option::is_some), "{name}");
            // Windows also lists the extents of the hidden disks. These virtual disks
            // have none.
            if is_alone {
                assert_eq!(extents, expected, "{name}");
                alone += 1;
            }
            checked += extents.len();
        }
    }
    assert!(checked > 300 && alone > 10, "{checked} {alone}");
}

/// The bytes of a map that come from the cache of a parity, and the zeros.
fn cached_and_zero(volume: &ManagedVolume) -> (u64, u64) {
    let segments = volume.map.segments().iter();
    segments.fold((0, 0), |(cached, zero), segment| match segment.mapping {
        Mapping::Parity { .. } => (cached, zero),
        Mapping::Zero => (cached, zero + segment.length),
        _ => (cached + segment.length, zero),
    })
}

/// Logs whose pages are all in the fixture. The scenarios wrote a known number of
/// bytes: in `m5wbc2`, 1500 requests of 4 KiB to different stripes, of which 1073 are
/// in the stripes and 427 are still in the cache.
#[test]
fn the_logs_tell_where_all_written_bytes_are() {
    for (part, name, expected) in [
        ("fixtures", "parity3_26100", (0, 0)),
        ("fixtures", "replacedrun", (0, 0)),
        ("fixtures", "ntfsparity", (10_159_616, 3_650_093_056)),
        ("scenarios/m5pj", "s4", (589_824, 2_146_893_824)),
        ("scenarios/m5pj2", "s5", (4_096, 2_138_570_752)),
        ("scenarios/m5pj3", "s2", (4_194_304, 2_143_289_344)),
        ("scenarios/m5wbc", "s5", (69_632, 2_147_414_016)),
        ("scenarios/m5wbc2", "s3", (4_096, 2_147_479_552)),
        (
            "scenarios/m5wbc2",
            "s4",
            (427 * 4_096, (4096 - 1073) * 0x8_0000 - 427 * 4_096),
        ),
        ("scenarios/m5thinwbc", "s2", (1_773_568, 3_733_254_144)),
    ] {
        let Some(pools) = pools(part) else {
            return;
        };
        let directory = pools.iter().find(|path| path.ends_with(name));
        let mut fixture = Fixture::read(directory.expect("a pool"));
        fixture.add_states();
        let wanted = fixture.manifest["space"]["guid"].clone();
        let (opened, _) = fixture.open();
        let (found, _) = all(&opened, name);
        let disk = found.iter().find(|disk| disk.volume.id == wanted);
        let disk = disk.expect("the first virtual disk");
        assert_eq!(cached_and_zero(&disk.volume), expected, "{part} {name}");
        assert_eq!(disk.cached_bytes, expected.0, "{part} {name}");
    }
}

/// Recorded pages of two parities of Windows, which have a pattern with the offset at
/// the start of each chunk. Windows moved a column of them to another disk.
#[test]
fn the_data_of_a_parity_is_the_one_of_windows() {
    const CHUNK: u64 = 0x4_0000;
    for (name, rows, row) in [("replacedpar", 1, 2 << 30), ("replacedrun", 4, 2 * SLAB)] {
        let Some(pools) = pools("fixtures") else {
            return;
        };
        let directory = pools.iter().find(|path| path.ends_with(name));
        let mut fixture = Fixture::read(directory.expect("a pool"));
        fixture.add_states();
        if name == "replacedpar" {
            // The pages of its logs are not in the fixture.
            fixture.reset_logs();
        }
        let wanted = fixture.manifest["space"]["guid"].clone();
        let (opened, _) = fixture.open();
        let (found, _) = all(&opened, name);
        let index = found.iter().position(|disk| disk.volume.id == wanted);
        let index = index.expect("the parity");
        let count = opened.members.len();
        for missing in std::iter::once(None).chain((0..count).map(Some)) {
            let missing: Vec<_> = missing.into_iter().collect();
            let volume = opened.assemble(index, &missing);
            // The fixture has the first 8 KiB of each chunk of three stripes.
            for chunk in (0..rows)
                .flat_map(|row_index| (0..6).map(move |chunk| row_index * row + chunk * CHUNK))
            {
                let mut start = [0; 16];
                volume.read_exact_at(chunk, &mut start).expect("the data");
                assert_eq!(start[..8], *b"SSPATTRN", "{name} {missing:?} {chunk:#x}");
                assert_eq!(start[8..], chunk.to_le_bytes(), "{name} {missing:?}");
                let (mut whole, mut other) = (vec![0; 8192], vec![0; 8192]);
                let complete = opened.assemble(index, &[]);
                complete.read_exact_at(chunk, &mut whole).expect("the data");
                volume.read_exact_at(chunk, &mut other).expect("the data");
                assert!(whole == other, "{name} {missing:?} {chunk:#x}");
            }
        }
    }
}

/// The steps of real changes, with the state databases that Windows wrote: new
/// disks, disks that leave, new virtual disks, and repairs.
#[test]
fn each_step_of_a_change_has_a_map() {
    let Some(pools) = pools("scenarios") else {
        return;
    };
    let mut with_states = 0;
    for directory in &pools {
        let mut fixture = Fixture::read(directory);
        let name = fixture.name.clone();
        let mut recorded = false;
        for disk in &fixture.disks {
            recorded |= disk.read(0x2100_0000, 4) == b"SDBC";
        }
        if recorded {
            with_states += 1;
        } else {
            fixture.add_states();
        }
        let (opened, _) = fixture.open();
        // The last steps of these changes remove the pool.
        let is_removed = ["o8 of c9ops", "p3 of c9smoke"].contains(&name.as_str());
        assert_eq!(opened.members.is_empty(), is_removed, "{name}");
        let (found, refused) = all(&opened, &name);
        assert!(refused.is_empty(), "{name}");
        for volume in &found {
            let places = volume.volume.map.segments().iter();
            let mut places = places.flat_map(|segment| segment.mapping.columns());
            // In these two steps, a disk was away.
            let is_degraded = ["s2 of m5stale", "s3 of m5stale"].contains(&name.as_str());
            assert_eq!(places.any(Option::is_none), is_degraded, "{name}");
        }
    }
    assert!(with_states > 40, "{with_states}");
}

/// The dual parities with an impulse have state databases in which Windows noted
/// that disks were missing.
#[test]
fn a_dual_parity_is_refused() {
    let Some(pools) = pools("data") else {
        return;
    };
    for directory in &pools {
        let fixture = Fixture::read(Path::new(directory));
        let name = fixture.name.clone();
        let (opened, _) = fixture.open();
        let (found, refused) = all(&opened, &name);
        assert_eq!((found.len(), refused.len()), (0, 1), "{name}");
    }
}

/// How many regions Windows listed after it stopped in different ways. Only a virtual
/// disk that it detached has none.
#[test]
fn the_written_regions_are_the_ones_of_windows() {
    let Some(pools) = pools("fixtures") else {
        return;
    };
    for (name, expected) in [
        ("drtnowrite", Copies::Same),
        ("drtdisc", Copies::Same),
        ("drtdism", Copies::Written { regions: 1 }),
        ("drtidle15", Copies::Written { regions: 1 }),
        ("drtkeep", Copies::Written { regions: 1 }),
        ("m4kn", Copies::Written { regions: 4 }),
    ] {
        let directory = pools.iter().find(|path| path.ends_with(name));
        let mut fixture = Fixture::read(directory.expect("a pool"));
        fixture.add_states();
        let (opened, _) = fixture.open();
        let (found, _) = all(&opened, name);
        assert_eq!(found[0].copies, expected, "{name}");
    }
}
