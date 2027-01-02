//! Metadata that is damaged or that wants to do damage.

use fsmnt_testkit::Cursor;
use nt_ldm::{LdmError, Member, Structure, unsupported_volumes, volumes};

use crate::support::{
    Group, MBR_CONTENTS, MBR_DATABASE, MBR_HEADERS, Part, SECTOR, component, disk4, group3, member,
    put, read, seal, volume,
};

fn group_of(sectors: u64, layout: u8, stripe: Option<(u64, u64)>, part: Part) -> Group {
    let kind = if layout == 3 { "raid5" } else { "gen" };
    Group::new(vec![
        group3(),
        disk4(2),
        volume(10, kind, 1, sectors),
        component(11, 10, layout, 1, stripe),
        part.record(),
    ])
}

const PART: Part = Part {
    id: 12,
    component: 11,
    disk: 2,
    start: 0,
    column_offset: 0,
    sectors: 1000,
    column: 0,
};

fn disk() -> Vec<u8> {
    group_of(1000, 2, None, PART).mbr_disk(2)
}

/// Changes all copies of a header and corrects the checksums.
fn patch(disk: &mut [u8], copies: &[usize], offset: usize, value: &[u8]) {
    for &copy in copies {
        put(disk, copy + offset, value);
        seal(&mut disk[copy..copy + SECTOR]);
    }
}

#[test]
fn other_disks_are_not_dynamic() {
    let mut ldm_type_only = vec![0; 1 << 20];
    ldm_type_only[0x1BE + 4] = 0x42;
    put(&mut ldm_type_only, 510, &[0x55, 0xAA]);
    let mut gpt = Group::new(vec![group3()]).gpt_disk(2);
    // Changes the type of the partition with the metadata.
    gpt[2 * SECTOR + 128] ^= 1;
    for disk in [
        Vec::new(),
        vec![0; 100],
        vec![0xFF; 1 << 20],
        ldm_type_only,
        gpt,
    ] {
        assert!(read(disk).expect("no error").is_none());
    }
}

#[test]
fn gpt_disk_without_its_private_header_is_damaged() {
    let mut disk = Group::new(vec![group3()]).gpt_disk(2);
    for sector in [1856, 2047] {
        disk[(34 + sector) * SECTOR] = 0;
    }
    assert!(matches!(
        read(disk),
        Err(LdmError::Missing(Structure::PrivateHeader))
    ));
}

#[test]
fn sector_size_is_checked() {
    for size in [0, 500, 1000, 1 << 31] {
        assert!(matches!(
            Member::read(&mut Cursor::new(disk()), 4 << 20, size),
            Err(LdmError::SectorSize(_))
        ));
    }
}

#[test]
fn checksums_are_checked() {
    for (copies, structure) in [
        (&MBR_HEADERS[..], Structure::PrivateHeader),
        (&MBR_CONTENTS[..], Structure::Contents),
    ] {
        let mut disk = disk();
        for &copy in copies {
            disk[copy + 0x1F0] ^= 1;
        }
        match read(disk) {
            Err(LdmError::Checksum(found)) => assert_eq!(found, structure),
            other => panic!("unexpected: {other:?}"),
        }
    }
}

#[test]
fn regions_outside_the_disk_are_refused() {
    let huge = u64::MAX.to_be_bytes();
    for offset in [0x11B, 0x123, 0x12B, 0x133] {
        let mut disk = disk();
        patch(&mut disk, &MBR_HEADERS, offset, &huge);
        assert!(matches!(
            read(disk),
            Err(LdmError::Malformed {
                structure: Structure::PrivateHeader,
                ..
            })
        ));
    }
    for offset in [0x2E, 0x36] {
        let mut disk = disk();
        patch(&mut disk, &MBR_CONTENTS, offset, &huge);
        assert!(matches!(
            read(disk),
            Err(LdmError::Malformed {
                structure: Structure::Contents,
                ..
            })
        ));
    }
    // The places of the tables are only a hint.
    let mut disk = disk();
    patch(&mut disk, &MBR_HEADERS, 0x13B, &huge);
    assert!(read(disk).expect("valid metadata").is_some());
}

#[test]
fn impossible_sizes_of_the_database_are_refused() {
    for (offset, value) in [
        (0x04, u32::MAX),
        (0x04, 0),
        (0x08, 0),
        (0x08, 16),
        (0x08, u32::MAX),
        (0x0C, 0),
        (0x0C, u32::MAX),
    ] {
        let mut disk = disk();
        put(&mut disk, MBR_DATABASE + offset, &value.to_be_bytes());
        assert!(
            matches!(
                read(disk),
                Err(LdmError::Malformed {
                    structure: Structure::Database,
                    ..
                })
            ),
            "{value:#x} at {offset:#x}"
        );
    }
}

/// Each bit of the used part of the database can be wrong. The result does not
/// matter, but there must be no panic.
#[test]
fn a_flipped_bit_does_not_panic() {
    let mut clean = group_of(256, 1, Some((128, 1)), PART).mbr_disk(2);
    // Without the free slots, a read is short.
    put(&mut clean, MBR_DATABASE + 0x04, &9_u32.to_be_bytes());
    let used = MBR_DATABASE..MBR_DATABASE + SECTOR + 5 * 128;
    let length = clean.len() as u64;
    let mut reader = Cursor::new(clean);
    for byte in used {
        for bit in 0..8 {
            reader.get_mut()[byte] ^= 1 << bit;
            if let Ok(Some(member)) = Member::read(&mut reader, length, 512) {
                let members = [member];
                if let Ok(volumes) = volumes(&members) {
                    assert!(volumes.len() <= 1);
                }
                assert!(unsupported_volumes(&members).is_ok_and(|refused| refused.len() <= 1));
            }
            reader.get_mut()[byte] ^= 1 << bit;
        }
    }
}

#[test]
fn hostile_volumes_are_refused() {
    let part = PART;
    for (name, group) in [
        ("empty", group_of(0, 2, None, part)),
        ("longer than its partition", group_of(1001, 2, None, part)),
        ("size overflow", group_of(u64::MAX / 512, 2, None, part)),
        (
            "partition after the end of the disk",
            group_of(
                1000,
                2,
                None,
                Part {
                    start: 8000,
                    ..part
                },
            ),
        ),
        (
            "partition overflow",
            group_of(
                1000,
                2,
                None,
                Part {
                    start: u64::MAX / 512,
                    ..part
                },
            ),
        ),
        (
            "empty partition",
            group_of(1000, 2, None, Part { sectors: 0, ..part }),
        ),
        (
            "gap before the partition",
            group_of(
                1000,
                2,
                None,
                Part {
                    column_offset: 8,
                    ..part
                },
            ),
        ),
        (
            "unknown disk",
            group_of(1000, 2, None, Part { disk: 77, ..part }),
        ),
        ("no chunk size", group_of(1000, 1, None, part)),
        ("empty chunk", group_of(1000, 1, Some((0, 1)), part)),
        ("no columns", group_of(1000, 1, Some((128, 0)), part)),
        (
            "too many columns",
            group_of(1000, 1, Some((128, u64::from(u32::MAX))), part),
        ),
        (
            "chunk overflow",
            group_of(1000, 3, Some((u64::MAX / 512, 3)), part),
        ),
        (
            "RAID 5 with one column",
            group_of(1000, 3, Some((128, 1)), part),
        ),
    ] {
        let members = [member(group.mbr_disk(2))];
        assert!(volumes(&members).is_err(), "{name}");
        let refused = unsupported_volumes(&members).expect("a readable group");
        assert_eq!(refused.len(), 1, "{name}");
    }
}

#[test]
fn disks_of_two_groups_do_not_mix() {
    let mut other = disk();
    let guid = crate::support::guid_text(0xAB);
    patch(&mut other, &MBR_HEADERS, 0xB0, guid.as_bytes());
    put(&mut other, MBR_DATABASE + 0x35, guid.as_bytes());
    // The first record is the one of the group. Its GUID is after two names.
    let record = MBR_DATABASE + SECTOR + 16 + 8;
    put(&mut other, record + 2 + 9 + 1, guid.as_bytes());
    let members = [member(disk()), member(other)];
    assert!(matches!(volumes(&members), Err(LdmError::MixedGroups)));
}
