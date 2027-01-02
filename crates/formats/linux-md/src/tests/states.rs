//! Members that are missing, old or in conflict.

use alloc::vec::Vec;

use super::support::{CHUNK, Superblock, map_of, members};
use crate::{MdError, Role, Unsupported, volumes};

fn columns(blocks: &[Superblock]) -> Vec<Option<usize>> {
    let members: Vec<_> = blocks.iter().map(Superblock::member).collect();
    let map = map_of(&members);
    let columns = map.segments()[0].mapping.columns();
    columns
        .iter()
        .map(|place| place.map(|place| place.member))
        .collect()
}

fn raid5() -> Vec<Superblock> {
    (0..3)
        .map(|slot| Superblock::new(5, 2, 3, slot, 4))
        .collect()
}

#[test]
fn an_absent_member_leaves_its_column_empty() {
    assert_eq!(columns(&raid5()[1..]), [None, Some(0), Some(1)]);
    assert_eq!(columns(&raid5()[..1]), [Some(0), None, None]);
    assert_eq!(volumes(&[]).expect("no volume"), Vec::new());
}

#[test]
fn an_old_member_is_missing() {
    let mut blocks = raid5();
    blocks[0].long(200, 9);
    assert_eq!(columns(&blocks), [Some(0), Some(1), Some(2)]);
    blocks[0].long(200, 8);
    assert_eq!(columns(&blocks), [None, Some(1), Some(2)]);
}

#[test]
fn the_newest_member_decides() {
    let mut blocks = raid5();
    // It is more than one event in front, and knows that the first member
    // failed. The size has grown.
    for block in &mut blocks[1..] {
        block
            .long(200, 11)
            .role(0, 0xfffe)
            .long(80, 24)
            .long(136, 32);
    }
    assert_eq!(columns(&blocks), [None, Some(1), Some(2)]);
    let newest: Vec<_> = blocks.iter().map(Superblock::member).collect();
    assert_eq!(map_of(&newest).length(), 2 * 3 * CHUNK);
    // The counter of a spare says nothing.
    let mut spare = Superblock::new(5, 0, 3, 7, 1);
    spare.long(200, 99);
    assert_eq!(spare.member().role(), Role::Spare);
    blocks.push(spare);
    assert_eq!(columns(&blocks), [None, Some(1), Some(2)]);
}

#[test]
fn a_recovery_counts_when_it_is_complete() {
    let mut blocks = raid5();
    blocks[1].word(8, 2).long(152, 31);
    assert_eq!(blocks[1].member().role(), Role::Recovering(1));
    assert_eq!(columns(&blocks), [Some(0), None, Some(2)]);
    blocks[1].long(152, 32);
    assert_eq!(columns(&blocks), [Some(0), Some(1), Some(2)]);
}

#[test]
fn a_replacement_fills_only_an_empty_slot() {
    let mut blocks = raid5();
    for block in &mut blocks {
        block.word(220, 4).role(3, 1);
    }
    let mut replacement = blocks[1].clone();
    replacement.word(160, 3).word(8, 16);
    assert!(replacement.member().is_replacement());
    blocks.insert(0, replacement);
    assert_eq!(columns(&blocks), [Some(1), Some(2), Some(3)]);
    blocks.remove(2);
    assert_eq!(columns(&blocks), [Some(1), Some(0), Some(2)]);
}

#[test]
fn a_missing_member_of_a_raid0_has_the_size_of_the_others() {
    let raid0 = |size, slot| {
        let mut block = Superblock::new(0, 2, 3, slot, size);
        block.word(8, 1 << 12);
        block.member()
    };
    let map = map_of(&[raid0(4, 0), raid0(4, 2)]);
    assert_eq!(map.length(), 12 * CHUNK);
    assert!(matches!(
        volumes(&[raid0(4, 0), raid0(5, 2)]),
        Err(MdError::UnknownSize(1))
    ));
}

#[test]
fn a_linear_array_needs_each_member() {
    let members = members(-1, 0, 3, 4);
    assert!(matches!(
        volumes(&members[1..]),
        Err(MdError::UnknownSize(0))
    ));
}

#[test]
fn members_of_different_arrays_do_not_mix() {
    let mut blocks = raid5();
    blocks[2].word(16, 1);
    let members: Vec<_> = blocks.iter().map(Superblock::member).collect();
    assert!(matches!(volumes(&members), Err(MdError::MixedGroups)));
}

#[test]
fn what_the_map_cannot_express_is_refused() {
    let refused = |level, layout| match volumes(&members(level, layout, 4, 4)) {
        Err(MdError::Unsupported(reason)) => reason,
        other => panic!("{level} {layout}: {other:?}"),
    };
    assert_eq!(refused(-4, 0), Unsupported::Level(-4));
    for (level, layout) in [(5, 6), (6, 7), (6, 21), (10, 0x0202), (10, 2), (10, 0x101)] {
        assert_eq!(
            refused(level, layout),
            Unsupported::Layout { level, layout }
        );
    }
    let mut block = Superblock::new(1, 0, 1, 0, 4);
    block.word(8, 1 << 13);
    assert!(matches!(
        volumes(&[block.member()]),
        Err(MdError::Unsupported(Unsupported::Features(0x2000)))
    ));
}
