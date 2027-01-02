//! Damaged and hostile superblocks.

use alloc::vec;

use fsmnt_parser_core::io::Cursor;

use super::support::{Superblock, members, read};
use crate::{MdError, Member, volumes};

#[test]
fn a_disk_without_md_is_no_error() {
    for length in [0, 1, 511, 4096, 8191, 8192, 12288, 65536, 131_072, 1 << 20] {
        assert!(read(&vec![0; length]).expect("no error").is_none());
        assert!(read(&vec![0xff; length]).expect("no error").is_none());
    }
}

#[test]
fn a_damaged_superblock_is_an_error() {
    let mut image = Superblock::new(5, 2, 3, 0, 4).image();
    image[4096 + 40] ^= 1;
    assert!(matches!(
        read(&image),
        Err(MdError::Checksum { offset: 4096, .. })
    ));
    for (offset, value, name) in [
        (220, 1921, "max_dev"),
        (92, 0, "raid_disks"),
        (92, 1921, "raid_disks"),
        (84, u32::MAX, "size"),
        (136, 4096, "data_size"),
        (132, u32::MAX, "data_size"),
    ] {
        let mut block = Superblock::new(5, 2, 3, 0, 4);
        block.word(offset, value);
        match read(&block.image()) {
            Err(MdError::Field {
                offset: 4096,
                field,
            }) => assert_eq!(field, name),
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn a_short_source_is_a_read_error() {
    let image = Superblock::new(5, 2, 3, 0, 4).image();
    let result = Member::read(&mut Cursor::new(&image), 1 << 30, 512);
    assert!(matches!(result, Err(MdError::Io(_))));
    for size in [0, 1, 256, 1000, 1 << 20] {
        let result = Member::read(&mut Cursor::new(&image), 1 << 20, size);
        assert!(matches!(result, Err(MdError::SectorSize(it)) if it == size));
    }
    let result = Member::read(&mut Cursor::new(&image), 1 << 20, 4096);
    assert!(result.expect("no error").is_some());
}

#[test]
fn the_newest_array_on_a_disk_counts() {
    let mut old = Superblock::new(5, 2, 3, 0, 4);
    old.long(64, 999).long(144, 2032);
    let mut image = Superblock::new(1, 0, 2, 0, 4).image();
    image[2032 * 512..2040 * 512].copy_from_slice(&old.image()[4096..8192]);
    let member = read(&image).expect("no error").expect("a member");
    assert_eq!(member.level(), crate::Level::Raid1);
    // A damaged one does not hide the other.
    image[4096 + 40] ^= 1;
    let member = read(&image).expect("no error").expect("a member");
    assert_eq!(member.level(), crate::Level::Raid5);
}

#[test]
fn no_value_of_a_field_causes_a_panic() {
    for (level, layout) in [(-1, 0), (0, 1), (1, 0), (5, 2), (6, 9), (10, 0x102)] {
        let others = members(level, layout, 4, 4);
        for offset in (0..272).step_by(4) {
            for value in [0, 1, 2, 7, 0xffff, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                let mut block = Superblock::new(level, layout, 4, 1, 4);
                // A superblock that is newer than the others decides.
                block.long(200, 11).word(offset, value);
                if offset == 220 && value > 1920 {
                    continue;
                }
                if let Ok(Some(member)) = read(&block.image()) {
                    let _ = volumes(core::slice::from_ref(&member));
                    let _ = volumes(&[others[0].clone(), member, others[2].clone()]);
                }
            }
        }
    }
}
