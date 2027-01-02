//! Superblocks for the tests, and a reader of the map that follows its
//! documentation.

use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{BlockMap, Mapping, ParityLayout, Place, SecondParity};
use fsmnt_parser_core::io::Cursor;

use crate::{Member, Result, volumes};

pub(super) const MIB: u64 = 1 << 20;
/// The chunk of the synthetic arrays, in sectors and in bytes.
pub(super) const CHUNK_SECTORS: u32 = 8;
pub(super) const CHUNK: u64 = 4096;
/// The data of a synthetic member starts here.
pub(super) const DATA_OFFSET: u64 = 64 * 512;

/// A superblock of the format 1.2 for a member of 1 MiB.
#[derive(Clone)]
pub(super) struct Superblock(pub(super) Vec<u8>);

impl Superblock {
    /// A member that has the data of `slot`. `chunks` is the size that the
    /// array uses of it.
    pub(super) fn new(level: i32, layout: u32, disks: u32, slot: u32, chunks: u64) -> Self {
        let sectors = chunks * u64::from(CHUNK_SECTORS);
        let mut block = Self(vec![0; 4096]);
        block
            .word(0, 0xa92b_4efc)
            .word(4, 1)
            .word(16, 0x1234_5678)
            .long(64, 1000)
            .word(72, level.cast_unsigned())
            .word(76, layout)
            .long(80, sectors)
            .word(88, CHUNK_SECTORS)
            .word(92, disks)
            .long(128, DATA_OFFSET / 512)
            .long(136, sectors)
            .long(144, 8)
            .word(160, slot)
            .long(200, 10)
            .long(208, u64::MAX)
            .word(220, disks);
        for role in 0..disks {
            block.role(role, u16::try_from(role).expect("a small role"));
        }
        block
    }

    pub(super) fn word(&mut self, offset: usize, value: u32) -> &mut Self {
        self.0[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub(super) fn long(&mut self, offset: usize, value: u64) -> &mut Self {
        self.0[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub(super) fn role(&mut self, device: u32, role: u16) -> &mut Self {
        let offset = 256 + 2 * usize::try_from(device).expect("a small number");
        self.0[offset..offset + 2].copy_from_slice(&role.to_le_bytes());
        self
    }

    /// Corrects the checksum, and puts the superblock in an image.
    pub(super) fn image(&self) -> Vec<u8> {
        let mut block = self.clone();
        let count = u32::from_le_bytes(block.0[220..224].try_into().expect("a word"));
        let end = 256 + 2 * usize::try_from(count).expect("a count");
        block.word(216, 0);
        let sum: u64 = block.0[..end.min(4096)]
            .chunks(4)
            .map(|word| {
                let mut bytes = [0; 4];
                bytes[..word.len()].copy_from_slice(word);
                u64::from(u32::from_le_bytes(bytes))
            })
            .sum();
        let sum = (sum & 0xffff_ffff) + (sum >> 32);
        block.word(216, u32::try_from(sum).expect("a folded sum"));
        let mut image = vec![0; usize::try_from(MIB).expect("a small length")];
        image[4096..8192].copy_from_slice(&block.0);
        image
    }

    pub(super) fn member(&self) -> Member {
        read(&self.image())
            .expect("a valid superblock")
            .expect("a member")
    }
}

pub(super) fn read(image: &[u8]) -> Result<Option<Member>> {
    let length = u64::try_from(image.len()).expect("a length");
    Member::read(&mut Cursor::new(image), length, 512)
}

/// The members of an array without a missing one.
pub(super) fn members(level: i32, layout: u32, disks: u32, chunks: u64) -> Vec<Member> {
    (0..disks)
        .map(|slot| Superblock::new(level, layout, disks, slot, chunks).member())
        .collect()
}

pub(super) fn map_of(members: &[Member]) -> BlockMap {
    let mut volumes = volumes(members).expect("a volume");
    assert_eq!(volumes.len(), 1);
    volumes.remove(0).map
}

/// A chunk of a RAID with parity: the columns of the data, of P and of Q, and
/// the row.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Stripe {
    pub(super) data: u64,
    pub(super) p: u64,
    pub(super) q: Option<u64>,
    pub(super) row: u64,
}

/// Finds P and Q of a row, and the data column of a position in the row.
pub(super) fn stripe(mapping: &Mapping, number: u64) -> Stripe {
    let (layout, second, first_stripe, columns) = match mapping {
        Mapping::Parity {
            layout,
            first_stripe,
            columns,
            ..
        } => (*layout, None, *first_stripe, columns),
        Mapping::DoubleParity {
            layout,
            second,
            first_stripe,
            columns,
            ..
        } => (*layout, Some(*second), *first_stripe, columns),
        other => panic!("no parity in {other:?}"),
    };
    let all = len(columns);
    let parities = if second.is_some() { 2 } else { 1 };
    let (position, row) = (number % (all - parities), number / (all - parities));
    let turn = first_stripe + row;
    // P goes round all columns, but not round a Q that stays in the last one.
    let round = if second == Some(SecondParity::LastColumn) {
        all - 1
    } else {
        all
    };
    let p = match layout {
        ParityLayout::LeftAsymmetric | ParityLayout::LeftSymmetric => round - 1 - turn % round,
        ParityLayout::RightAsymmetric | ParityLayout::RightSymmetric => turn % round,
        ParityLayout::First => 0,
        ParityLayout::Last => all - parities,
    };
    let q = second.map(|second| match second {
        SecondParity::AfterP => (p + 1) % all,
        SecondParity::BeforeP => (p + all - 1) % all,
        SecondParity::LastColumn => all - 1,
    });
    let first = match layout {
        ParityLayout::LeftSymmetric | ParityLayout::RightSymmetric => p + 1,
        _ => 0,
    };
    let data = (0..round)
        .map(|column| (first + column) % round)
        .filter(|column| *column != p && Some(*column) != q)
        .nth(usize::try_from(position).expect("a position"))
        .expect("a data column");
    Stripe { data, p, q, row }
}

/// Returns where the byte of a volume is.
pub(super) fn locate(map: &BlockMap, offset: u64) -> Vec<Place> {
    let segment = map.segment_at(offset).expect("an offset in the volume");
    let relative = offset - segment.start;
    let at = |columns: &[Option<Place>], column: u64, skipped: u64| {
        let place = columns[usize::try_from(column).expect("a column")].expect("a member");
        Place {
            member: place.member,
            offset: place.offset + skipped,
        }
    };
    match &segment.mapping {
        Mapping::Linear(place) => vec![at(&[*place], 0, relative)],
        Mapping::Mirrored(columns) => (0..len(columns))
            .map(|column| at(columns, column, relative))
            .collect(),
        Mapping::Striped { chunk, columns } => {
            let (number, all) = (relative / chunk, len(columns));
            vec![at(
                columns,
                number % all,
                number / all * chunk + relative % chunk,
            )]
        }
        Mapping::StripedCopies {
            chunk,
            copies,
            columns,
        } => {
            let first = relative / chunk * u64::try_from(*copies).expect("a count");
            (first..first + u64::try_from(*copies).expect("a count"))
                .map(|number| {
                    let all = len(columns);
                    at(
                        columns,
                        number % all,
                        number / all * chunk + relative % chunk,
                    )
                })
                .collect()
        }
        Mapping::Parity { chunk, columns, .. } | Mapping::DoubleParity { chunk, columns, .. } => {
            let stripe = stripe(&segment.mapping, relative / chunk);
            vec![at(
                columns,
                stripe.data,
                stripe.row * chunk + relative % chunk,
            )]
        }
        Mapping::Zero => vec![],
    }
}

pub(super) fn len<T>(items: &[T]) -> u64 {
    u64::try_from(items.len()).expect("a count")
}
