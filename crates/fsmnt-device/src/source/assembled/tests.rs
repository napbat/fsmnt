use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{
    BlockMap, Mapping, ParityLayout, Place, SecondParity, Segment, Syndrome,
};
use fsmnt_parser_core::io::ReadAt;

use super::{AssembledVolume, AssemblyError, VolumeReadError, raid};
use crate::source::{DeviceMember, SourceMemberId};

const CHUNK: usize = 16;
const ROWS: usize = 40;
/// The data of each member starts here.
const START: usize = 5;

fn member(index: usize, bytes: Vec<u8>) -> DeviceMember {
    let length = u64::try_from(bytes.len()).expect("length");
    let identity = SourceMemberId::Synthetic(index.to_string());
    DeviceMember::new(identity, Box::new(bytes), length, 512).expect("member")
}

fn data(length: usize) -> Vec<u8> {
    let mut state = 1_u32;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_le_bytes()[2]
        })
        .collect()
}

fn places(count: usize) -> Vec<Option<Place>> {
    let offset = u64::try_from(START).expect("offset");
    (0..count)
        .map(|member| Some(Place { member, offset }))
        .collect()
}

fn whole(length: usize, mapping: Mapping) -> BlockMap {
    BlockMap::new(vec![Segment {
        start: 0,
        length: u64::try_from(length).expect("length"),
        mapping,
    }])
    .expect("a map")
}

fn read(map: &BlockMap, disks: &[Vec<u8>], lost: &[usize]) -> Result<Vec<u8>, AssemblyError> {
    let members = disks
        .iter()
        .enumerate()
        .map(|(index, disk)| (!lost.contains(&index)).then(|| member(index, disk.clone())));
    let volume = AssembledVolume::new(map.clone(), members.collect())?;
    let mut bytes = vec![0; usize::try_from(map.length()).expect("length")];
    volume
        .read_exact_at(0, &mut bytes)
        .expect("read the volume");
    Ok(bytes)
}

/// Writes `data` as a RAID does. The parity comes from its definition and not
/// from the code that rebuilds.
fn write_parity(
    data: &[u8],
    columns: usize,
    syndrome: Syndrome,
    place: impl Fn(u64) -> raid::Stripe,
) -> Vec<Vec<u8>> {
    let mut disks = vec![vec![0; START + ROWS * CHUNK]; columns];
    let at = |row: u64| START + usize::try_from(row).expect("row") * CHUNK;
    let mut stripes = Vec::new();
    for (index, chunk) in (0..).zip(data.chunks(CHUNK)) {
        let stripe = place(index);
        disks[stripe.data][at(stripe.row)..][..CHUNK].copy_from_slice(chunk);
        stripes.push(stripe);
    }
    for stripe in stripes {
        let parity: Vec<usize> = [Some(stripe.p), stripe.q].into_iter().flatten().collect();
        for byte in at(stripe.row)..at(stripe.row) + CHUNK {
            let (mut p, mut q, mut factor) = (0, 0, 1_u16);
            let first = match (syndrome, stripe.q) {
                (Syndrome::AfterQ, Some(q)) => q + 1,
                _ => 0,
            };
            for column in (0..columns).map(|step| (first + step) % columns) {
                let is_parity = parity.contains(&column);
                if is_parity && syndrome == Syndrome::AfterQ {
                    continue;
                }
                let value = if is_parity { 0 } else { disks[column][byte] };
                p ^= value;
                let mut product = 0_u16;
                for bit in 0..8 {
                    if value >> bit & 1 == 1 {
                        product ^= factor << bit;
                    }
                }
                for bit in (8..16).rev() {
                    if product >> bit & 1 == 1 {
                        product ^= 0x11D << (bit - 8);
                    }
                }
                q ^= product.to_le_bytes()[0];
                factor <<= 1;
                if factor > 0xFF {
                    factor ^= 0x11D;
                }
            }
            disks[stripe.p][byte] = p;
            if let Some(column) = stripe.q {
                disks[column][byte] = q;
            }
        }
    }
    disks
}

fn rotation(layout: ParityLayout, columns: usize, first_stripe: u64) -> raid::Rotation {
    raid::Rotation {
        layout,
        first_stripe,
        columns,
    }
}

const LAYOUTS: [ParityLayout; 6] = [
    ParityLayout::LeftAsymmetric,
    ParityLayout::LeftSymmetric,
    ParityLayout::RightAsymmetric,
    ParityLayout::RightSymmetric,
    ParityLayout::First,
    ParityLayout::Last,
];

/// The tables in the documentation of md, `D` for a chunk of data.
#[test]
fn the_layouts_are_the_ones_of_the_kernel() {
    let row = |stripe: &dyn Fn(u64) -> raid::Stripe, columns: usize, per_row: u64, row: u64| {
        let mut text = vec![String::new(); columns];
        for index in row * per_row..(row + 1) * per_row {
            let stripe = stripe(index);
            assert_eq!(stripe.row, row);
            text[stripe.data] = index.to_string();
            text[stripe.p] = "P".to_string();
            if let Some(q) = stripe.q {
                text[q] = "Q".to_string();
            }
        }
        text.join(" ")
    };
    for (layout, expected) in [
        (
            ParityLayout::LeftAsymmetric,
            ["0 1 2 P", "3 4 P 5", "6 P 7 8"],
        ),
        (
            ParityLayout::LeftSymmetric,
            ["0 1 2 P", "4 5 P 3", "8 P 6 7"],
        ),
        (
            ParityLayout::RightAsymmetric,
            ["P 0 1 2", "3 P 4 5", "6 7 P 8"],
        ),
        (
            ParityLayout::RightSymmetric,
            ["P 0 1 2", "5 P 3 4", "7 8 P 6"],
        ),
        (ParityLayout::First, ["P 0 1 2", "P 3 4 5", "P 6 7 8"]),
        (ParityLayout::Last, ["0 1 2 P", "3 4 5 P", "6 7 8 P"]),
    ] {
        let find = |index| rotation(layout, 4, 0).with_parity(index);
        let found = [0, 1, 2].map(|number| row(&find, 4, 3, number));
        assert_eq!(found, expected, "{layout:?}");
    }
    for (layout, expected) in [
        (
            ParityLayout::LeftAsymmetric,
            ["Q 0 1 2 P", "3 4 5 P Q", "6 7 P Q 8"],
        ),
        (
            ParityLayout::LeftSymmetric,
            ["Q 0 1 2 P", "3 4 5 P Q", "7 8 P Q 6"],
        ),
        (
            ParityLayout::RightAsymmetric,
            ["P Q 0 1 2", "3 P Q 4 5", "6 7 P Q 8"],
        ),
        (
            ParityLayout::RightSymmetric,
            ["P Q 0 1 2", "5 P Q 3 4", "7 8 P Q 6"],
        ),
        (ParityLayout::First, ["P Q 0 1 2", "P Q 3 4 5", "P Q 6 7 8"]),
        (ParityLayout::Last, ["0 1 2 P Q", "3 4 5 P Q", "6 7 8 P Q"]),
    ] {
        let find = |index| rotation(layout, 5, 0).with_double_parity(SecondParity::AfterP, index);
        let found = [0, 1, 2].map(|number| row(&find, 5, 3, number));
        assert_eq!(found, expected, "{layout:?}");
    }
}

#[test]
fn one_parity_gives_back_any_lost_disk() {
    let chunk = u64::try_from(CHUNK).expect("chunk");
    let data = data(3 * ROWS * CHUNK);
    for layout in LAYOUTS {
        let disks = write_parity(&data, 4, Syndrome::AfterQ, |index| {
            rotation(layout, 4, 7).with_parity(index)
        });
        let map = whole(
            data.len(),
            Mapping::Parity {
                chunk,
                layout,
                first_stripe: 7,
                columns: places(4),
            },
        );
        assert!(
            read(&map, &disks, &[]).expect("complete") == data,
            "{layout:?}"
        );
        for lost in 0..4 {
            let found = read(&map, &disks, &[lost]).expect("one disk is lost");
            assert!(found == data, "{layout:?} without {lost}");
        }
        assert!(matches!(
            read(&map, &disks, &[0, 2]),
            Err(AssemblyError::Incomplete { .. })
        ));
    }
}

#[test]
fn two_parities_give_back_any_two_lost_disks() {
    let chunk = u64::try_from(CHUNK).expect("chunk");
    let data = data(4 * ROWS * CHUNK);
    let rotating = LAYOUTS.map(|layout| (layout, SecondParity::AfterP));
    let others = [
        (ParityLayout::LeftSymmetric, SecondParity::BeforeP),
        (ParityLayout::LeftAsymmetric, SecondParity::LastColumn),
        (ParityLayout::RightSymmetric, SecondParity::LastColumn),
    ];
    for (layout, second) in rotating.into_iter().chain(others) {
        for syndrome in [Syndrome::AfterQ, Syndrome::ByColumn] {
            let disks = write_parity(&data, 6, syndrome, |index| {
                rotation(layout, 6, 3).with_double_parity(second, index)
            });
            let map = whole(
                data.len(),
                Mapping::DoubleParity {
                    chunk,
                    layout,
                    second,
                    syndrome,
                    first_stripe: 3,
                    columns: places(6),
                },
            );
            for first in 0..6 {
                for last in first..6 {
                    let found = read(&map, &disks, &[first, last]).expect("two disks are lost");
                    assert!(
                        found == data,
                        "{layout:?} {second:?} {syndrome:?} without {first} and {last}"
                    );
                }
            }
            assert!(read(&map, &disks, &[0, 1, 2]).is_err());
        }
    }
}

#[test]
fn stripes_and_copies_go_round_the_columns() {
    let disk = |text: &str| [&[b'-'; START][..], text.as_bytes()].concat();
    let map = whole(
        12,
        Mapping::Striped {
            chunk: 2,
            columns: places(3),
        },
    );
    let disks = [disk("aadd"), disk("bbee"), disk("ccff")];
    assert_eq!(read(&map, &disks, &[]).expect("complete"), b"aabbccddeeff");
    assert!(read(&map, &disks, &[1]).is_err());

    // Two copies on three disks: the second copy of `b` is in the next row.
    let map = whole(
        12,
        Mapping::StripedCopies {
            chunk: 2,
            copies: 2,
            columns: places(3),
        },
    );
    let disks = [disk("aabbddee"), disk("aaccddff"), disk("bbcceeff")];
    for lost in [&[][..], &[0], &[1], &[2]] {
        let found = read(&map, &disks, lost).expect("one copy is enough");
        assert_eq!(found, b"aabbccddeeff", "without {lost:?}");
    }
    assert!(read(&map, &disks, &[0, 1]).is_err());
}

#[test]
fn a_bad_sector_comes_from_another_member() {
    // The second disk is too short, which fails like a bad sector.
    let data = data(3 * ROWS * CHUNK);
    let place = |index| rotation(ParityLayout::LeftSymmetric, 4, 0).with_parity(index);
    let mut disks = write_parity(&data, 4, Syndrome::AfterQ, place);
    disks[1].truncate(START + 3 * CHUNK);
    let map = whole(
        data.len(),
        Mapping::Parity {
            chunk: u64::try_from(CHUNK).expect("chunk"),
            layout: ParityLayout::LeftSymmetric,
            first_stripe: 0,
            columns: places(4),
        },
    );
    assert!(read(&map, &disks, &[]).expect("complete") == data);
}

#[test]
fn a_part_without_its_member_gives_an_error_and_the_rest_can_be_read() {
    let segment = |start, mapping| Segment {
        start,
        length: 4,
        mapping,
    };
    let place = |member| Mapping::Linear(Some(Place { member, offset: 1 }));
    let map = BlockMap::new(vec![
        segment(0, place(0)),
        segment(4, Mapping::Zero),
        segment(8, place(1)),
    ])
    .expect("a map");
    let members = || vec![Some(member(0, b"-abcd".to_vec())), None];
    assert!(matches!(
        AssembledVolume::new(map.clone(), members()),
        Err(AssemblyError::Incomplete {
            lost: 4,
            length: 12
        })
    ));
    let volume = AssembledVolume::new_incomplete(map.clone(), members()).expect("a part");
    let mut bytes = [1; 12];
    assert_eq!(volume.read_at(0, &mut bytes).expect("the good part"), 8);
    assert_eq!(&bytes[..8], b"abcd\0\0\0\0");
    let error = volume.read_at(8, &mut bytes).expect_err("the lost part");
    assert_eq!(
        error.to_string(),
        fsmnt_parser_core::io::Error::from(VolumeReadError::MissingMember).to_string()
    );
    #[cfg(feature = "std")]
    assert_eq!(
        error.get_ref().and_then(|cause| cause.downcast_ref()),
        Some(&VolumeReadError::MissingMember)
    );
    volume
        .read_exact_at(2, &mut bytes[..2])
        .expect("read again");
    assert_eq!(&bytes[..2], b"cd");

    assert!(matches!(
        AssembledVolume::new(map, vec![Some(member(0, Vec::new()))]),
        Err(AssemblyError::UnknownMember {
            member: 1,
            count: 1
        })
    ));
}
