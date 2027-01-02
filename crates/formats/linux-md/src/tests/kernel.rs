//! Compares the maps with the formulas of the kernel (Linux 6.6).

use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{Mapping, Place, Syndrome};

use super::support::{CHUNK, DATA_OFFSET, Stripe, Superblock, locate, map_of, members, stripe};

/// `raid5_compute_sector` of `drivers/md/raid5.c`. Also returns `ddf_layout`.
fn raid5_compute_sector(level: i32, algorithm: u32, disks: u64, chunk: u64) -> (Stripe, bool) {
    let data_disks = disks - if level == 6 { 2 } else { 1 };
    let (mut dd, row) = (chunk % data_disks, chunk / data_disks);
    let skip_two = |dd: u64, pd: u64| {
        if pd == disks - 1 {
            (dd + 1, 0)
        } else {
            (if dd >= pd { dd + 2 } else { dd }, pd + 1)
        }
    };
    let skip = |dd: u64, pd: u64| if dd >= pd { dd + 1 } else { dd };
    let (mut qd, mut ddf) = (None, false);
    let pd = match (level, algorithm) {
        (4, _) | (5, 5) => data_disks,
        (5, 0 | 1) => {
            let pd = [data_disks - row % disks, row % disks][usize::from(algorithm == 1)];
            dd = skip(dd, pd);
            pd
        }
        (5, 2 | 3) => {
            let pd = [data_disks - row % disks, row % disks][usize::from(algorithm == 3)];
            dd = (pd + 1 + dd) % disks;
            pd
        }
        (5, 4) => {
            dd += 1;
            0
        }
        (6, 0 | 1 | 8 | 9) => {
            let pd = match algorithm {
                0 => disks - 1 - row % disks,
                9 => disks - 1 - (row + 1) % disks,
                _ => row % disks,
            };
            let (data, q) = skip_two(dd, pd);
            (dd, qd, ddf) = (data, Some(q), algorithm >= 8);
            pd
        }
        (6, 2 | 3) => {
            let pd = [disks - 1 - row % disks, row % disks][usize::from(algorithm == 3)];
            qd = Some((pd + 1) % disks);
            dd = (pd + 2 + dd) % disks;
            pd
        }
        (6, 4) => {
            (dd, qd) = (dd + 2, Some(1));
            0
        }
        (6, 5) => {
            qd = Some(data_disks + 1);
            data_disks
        }
        (6, 10) => {
            let pd = disks - 1 - row % disks;
            qd = Some((pd + disks - 1) % disks);
            dd = (pd + 1 + dd) % disks;
            ddf = true;
            pd
        }
        (6, 16..=20) => {
            qd = Some(disks - 1);
            let round = disks - 1;
            let pd = match algorithm {
                16 | 18 => data_disks - row % round,
                17 | 19 => row % round,
                _ => 0,
            };
            dd = if matches!(algorithm, 18 | 19) {
                (pd + 1 + dd) % round
            } else {
                skip(dd, pd)
            };
            pd
        }
        _ => panic!("no algorithm {algorithm} at level {level}"),
    };
    let stripe = Stripe {
        data: dd,
        p: pd,
        q: qd,
        row,
    };
    (stripe, ddf)
}

#[test]
fn parity_goes_round_as_in_the_kernel() {
    let raid6 = (0..=5).chain(8..=10).chain(16..=20).map(|it| (6, it));
    let cases = [(4, 0), (4, 5)]
        .into_iter()
        .chain((0..=5).map(|it| (5, it)))
        .chain(raid6);
    for (level, algorithm) in cases {
        for disks in 4..=7_u32 {
            let rows = 2 * u64::from(disks) + 1;
            let map = map_of(&members(level, algorithm, disks, rows));
            let data = u64::from(disks) - if level == 6 { 2 } else { 1 };
            assert_eq!(map.length(), rows * data * CHUNK);
            let [segment] = map.segments() else {
                panic!("more than one segment");
            };
            for chunk in 0..rows * data {
                let (expected, ddf) =
                    raid5_compute_sector(level, algorithm, u64::from(disks), chunk);
                let case = (level, algorithm, disks, chunk);
                assert_eq!(stripe(&segment.mapping, chunk), expected, "{case:?}");
                let place = Place {
                    member: usize::try_from(expected.data).expect("a member"),
                    offset: DATA_OFFSET + expected.row * CHUNK + 5,
                };
                assert_eq!(locate(&map, chunk * CHUNK + 5), [place], "{case:?}");
                if let Mapping::DoubleParity { syndrome, .. } = &segment.mapping {
                    assert_eq!(*syndrome == Syndrome::ByColumn, ddf, "{case:?}");
                }
            }
        }
    }
}

#[test]
fn raid10_copies_are_next_to_each_other() {
    // `__raid10_find_phys` and `raid10_size` of `drivers/md/raid10.c`.
    for (near, disks) in [(2, 2_u32), (2, 4), (2, 5), (3, 4), (3, 3)] {
        let map = map_of(&members(10, 0x100 | near, disks, 7));
        let (near, all) = (u64::from(near), u64::from(disks));
        assert_eq!(map.length(), 7 * all / near * CHUNK);
        for chunk in 0..7 * all / near {
            let (mut dev, mut row) = (chunk * near % all, chunk * near / all);
            let mut expected = Vec::new();
            for _ in 0..near {
                expected.push(Place {
                    member: usize::try_from(dev).expect("a member"),
                    offset: DATA_OFFSET + row * CHUNK,
                });
                dev += 1;
                if dev >= all {
                    (dev, row) = (0, row + 1);
                }
            }
            assert_eq!(locate(&map, chunk * CHUNK), expected, "{near} of {disks}");
        }
    }
}

#[test]
fn raid1_has_all_data_on_each_member() {
    let map = map_of(&members(1, 0, 3, 7));
    assert_eq!(map.length(), 7 * CHUNK);
    let expected: Vec<Place> = (0..3)
        .map(|member| Place {
            member,
            offset: DATA_OFFSET + 5000,
        })
        .collect();
    assert_eq!(locate(&map, 5000), expected);
}

/// `create_strip_zones` and `map_sector` of `drivers/md/raid0.c`, in chunks.
fn raid0_place(sizes: &[u64], is_original: bool, chunk: u64) -> (usize, u64) {
    let (mut dev_start, mut zone_start) = (0, 0);
    loop {
        let devices: Vec<usize> = (0..sizes.len())
            .filter(|device| sizes[*device] > dev_start)
            .collect();
        let end = devices
            .iter()
            .map(|device| sizes[*device])
            .min()
            .expect("a zone");
        let count = u64::try_from(devices.len()).expect("a count");
        let zone_end = zone_start + (end - dev_start) * count;
        if chunk < zone_end {
            let in_zone = chunk - zone_start;
            let turn = if is_original { chunk } else { in_zone } % count;
            let device = devices[usize::try_from(turn).expect("a device")];
            return (device, dev_start + in_zone / count);
        }
        (dev_start, zone_start) = (end, zone_end);
    }
}

fn striped_members(layout: Option<u32>, sizes: &[u64]) -> Vec<crate::Member> {
    let disks = u32::try_from(sizes.len()).expect("a count");
    (0..)
        .zip(sizes)
        .map(|(slot, size)| {
            let mut block = Superblock::new(0, layout.unwrap_or(0), disks, slot, *size);
            // A size that is no multiple of the chunk. The rest is not used.
            block.long(136, size * 8 + 3);
            block.word(8, if layout.is_some() { 1 << 12 } else { 0 });
            block.member()
        })
        .collect()
}

#[test]
fn raid0_zones_follow_both_layouts() {
    for sizes in [
        vec![5, 5, 5],
        vec![3, 7, 5, 7],
        vec![7, 2, 9],
        vec![4, 11, 6, 9, 11],
    ] {
        for layout in [1, 2] {
            let map = map_of(&striped_members(Some(layout), &sizes));
            let chunks: u64 = sizes.iter().sum();
            assert_eq!(map.length(), chunks * CHUNK);
            for chunk in 0..chunks {
                let (member, row) = raid0_place(&sizes, layout == 1, chunk);
                let place = Place {
                    member,
                    offset: DATA_OFFSET + row * CHUNK + 9,
                };
                assert_eq!(
                    locate(&map, chunk * CHUNK + 9),
                    [place],
                    "{sizes:?} {layout}"
                );
            }
        }
    }
}

#[test]
fn raid0_needs_its_layout_only_for_a_later_zone_of_more_members() {
    assert!(crate::volumes(&striped_members(None, &[5, 5])).is_ok());
    assert!(crate::volumes(&striped_members(None, &[5, 9, 5])).is_ok());
    assert!(matches!(
        crate::volumes(&striped_members(None, &[5, 9, 9])),
        Err(crate::MdError::Unsupported(
            crate::Unsupported::UnrecordedLayout
        ))
    ));
}

#[test]
fn linear_members_follow_one_another() {
    let sizes = [3, 8, 5];
    let members: Vec<_> = (0..)
        .zip(sizes)
        .map(|(slot, size)| Superblock::new(-1, 0, 3, slot, size).member())
        .collect();
    let map = map_of(&members);
    assert_eq!(map.length(), 16 * CHUNK);
    for (chunk, member, row) in [(0, 0, 0), (2, 0, 2), (3, 1, 0), (10, 1, 7), (11, 2, 0)] {
        let place = Place {
            member,
            offset: DATA_OFFSET + row * CHUNK,
        };
        assert_eq!(locate(&map, chunk * CHUNK), [place]);
    }
}
