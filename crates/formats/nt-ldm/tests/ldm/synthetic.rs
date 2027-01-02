//! The volume types and the states of a group.

use fsmnt_parser_core::block_map::{ManagedVolume, Mapping, ParityLayout, Place};
use nt_ldm::{DatabaseState, LdmError, Structure, VolumeKind, unsupported_volumes, volumes};

use crate::support::{at, member, segments};
use fsmnt_testkit::ldm::{
    GPT_DATA, Group, MBR_DATABASE, MBR_HEADERS, MIB, Part, component, component_in_state, disk3,
    disk4, disk4_with_flags, group3, group4, guid, guid_text, put, volume, with_status,
};

const VOLUME: u64 = 10;
const CHUNK: u64 = 128;

/// A partition at sector 65 of its disk, as Windows places the first one.
fn part(id: u64, component: u64, disk: u64, column: u64, sectors: u64) -> Part {
    Part {
        id,
        component,
        disk,
        start: 65,
        column_offset: 0,
        sectors,
        column,
    }
}

/// The records of a volume on the disks 2, 3 and 4.
fn records(own: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut records = vec![group3(), disk3(2), disk4(3), disk4(4)];
    records.extend(own);
    records
}

fn simple() -> Vec<Vec<u8>> {
    records(vec![
        volume(VOLUME, "gen", 1, 1000),
        component(11, VOLUME, 2, 1, None),
        part(12, 11, 2, 0, 1000).record(),
    ])
}

fn mirror() -> Vec<Vec<u8>> {
    records(vec![
        volume(VOLUME, "gen", 2, 1000),
        component(11, VOLUME, 2, 1, None),
        component(21, VOLUME, 2, 1, None),
        part(12, 11, 2, 0, 1000).record(),
        part(22, 21, 3, 0, 1000).record(),
    ])
}

fn raid5() -> Vec<Vec<u8>> {
    records(vec![
        volume(VOLUME, "raid5", 1, 4 * CHUNK),
        component(11, VOLUME, 3, 3, Some((CHUNK, 3))),
        part(12, 11, 2, 0, 2 * CHUNK).record(),
        part(13, 11, 3, 1, 2 * CHUNK).record(),
        part(14, 11, 4, 2, 2 * CHUNK).record(),
    ])
}

/// Reads the group from the MBR disks with these GUIDs, and returns its volume.
fn only_volume(records: Vec<Vec<u8>>, disks: &[u8]) -> ManagedVolume {
    let group = Group::new(records);
    let members: Vec<_> = disks
        .iter()
        .map(|&seed| member(&group.mbr_disk(seed)))
        .collect();
    let [volume] = volumes(&members)
        .expect("a readable group")
        .try_into()
        .expect("one volume");
    volume
}

#[test]
fn simple_volume_and_getters() {
    let group = Group::new(simple());
    let disk = member(&group.mbr_disk(2));
    assert_eq!(disk.group(), guid(0xD6));
    assert_eq!(disk.group_name(), "TEST-Dg0");
    assert_eq!(disk.disk_guid(), guid(2));
    assert_eq!(disk.disk_name(), Some("Disk2"));
    assert_eq!((disk.state(), disk.sequence()), (DatabaseState::Clean, 9));
    assert_eq!(disk.data_offset(), 63 * 512);
    let names: Vec<_> = disk.disks().map(|disk| disk.name.to_owned()).collect();
    assert_eq!(names, ["Disk2", "Disk3", "Disk4"]);
    let info = disk.volumes().next().expect("a volume");
    assert_eq!((info.name, info.guid), ("Volume10", guid(10)));
    assert_eq!(info.kind, Some(VolumeKind::Simple));
    assert_eq!((info.length, info.state), (512_000, "ACTIVE"));
    assert_eq!((info.partition_type, info.drive_hint), (7, Some("E:")));
    let partition = disk.partitions().next().expect("a partition");
    assert_eq!((partition.name, partition.volume), ("Disk2-12", "Volume10"));
    assert_eq!((partition.offset, partition.length), (128 * 512, 512_000));

    let volume = only_volume(simple(), &[2]);
    assert_eq!(volume.id, guid_text(10));
    assert_eq!(volume.name, "TEST-Dg0/Volume10");
    assert_eq!(segments(&volume), [(0, 1000, Mapping::Linear(at(0, 65)))]);
}

#[test]
fn spanned_volume_over_mbr_and_gpt_disks() {
    let second = Part {
        column_offset: 600,
        ..part(13, 11, 3, 0, 400)
    };
    let group = Group::new(records(vec![
        volume(VOLUME, "gen", 1, 1000),
        component(11, VOLUME, 2, 2, None),
        // The order of the records is not the order in the volume.
        second.record(),
        part(14, 11, 2, 0, 600).record(),
    ]));
    let members = [member(&group.gpt_disk(3)), member(&group.mbr_disk(2))];
    assert_eq!(
        members[0].volumes().next().and_then(|volume| volume.kind),
        Some(VolumeKind::Spanned)
    );
    let mapped = volumes(&members).expect("a readable group");
    let on_gpt = Place {
        member: 0,
        offset: (GPT_DATA + 65) * 512,
    };
    assert_eq!(
        segments(&mapped[0]),
        [
            (0, 600, Mapping::Linear(at(1, 65))),
            (600, 400, Mapping::Linear(Some(on_gpt))),
        ]
    );
}

#[test]
fn striped_volume() {
    let striped = records(vec![
        volume(VOLUME, "gen", 1, 4 * CHUNK),
        component(11, VOLUME, 1, 2, Some((CHUNK, 2))),
        part(13, 11, 3, 1, 2 * CHUNK).record(),
        part(12, 11, 2, 0, 2 * CHUNK).record(),
    ]);
    assert_eq!(
        segments(&only_volume(striped, &[3, 2])),
        [(
            0,
            4 * CHUNK,
            Mapping::Striped {
                chunk: CHUNK * 512,
                columns: vec![at(1, 65), at(0, 65)],
            }
        )]
    );
}

#[test]
fn mirror_with_a_missing_disk() {
    let columns = |disks: &[u8]| match segments(&only_volume(mirror(), disks)).remove(0) {
        (0, 1000, Mapping::Mirrored(columns)) => columns,
        other => panic!("not a mirror: {other:?}"),
    };
    assert_eq!(columns(&[2, 3]), [at(0, 65), at(1, 65)]);
    assert_eq!(columns(&[3]), [None, at(0, 65)]);
    assert_eq!(columns(&[4]), [None, None]);
}

#[test]
fn mirror_of_spans_has_a_segment_for_each_boundary() {
    let extent = |id, component, disk, start, column_offset, sectors| {
        Part {
            id,
            component,
            disk,
            start,
            column_offset,
            sectors,
            column: 0,
        }
        .record()
    };
    let spans = records(vec![
        volume(VOLUME, "gen", 2, 1000),
        component(11, VOLUME, 2, 2, None),
        component(21, VOLUME, 2, 2, None),
        extent(12, 11, 2, 100, 0, 300),
        extent(13, 11, 2, 2000, 300, 700),
        extent(22, 21, 3, 100, 0, 600),
        extent(23, 21, 3, 2000, 600, 400),
    ]);
    assert_eq!(
        segments(&only_volume(spans, &[2, 3])),
        [
            (0, 300, Mapping::Mirrored(vec![at(0, 100), at(1, 100)])),
            (300, 300, Mapping::Mirrored(vec![at(0, 2000), at(1, 400)])),
            (600, 400, Mapping::Mirrored(vec![at(0, 2300), at(1, 2000)])),
        ]
    );
}

#[test]
fn mirror_of_stripes_puts_the_copies_of_a_column_together() {
    let stripes = records(vec![
        volume(VOLUME, "gen", 2, 4 * CHUNK),
        component(11, VOLUME, 1, 2, Some((CHUNK, 2))),
        component(21, VOLUME, 1, 2, Some((CHUNK, 2))),
        part(12, 11, 2, 0, 2 * CHUNK).record(),
        part(13, 11, 3, 1, 2 * CHUNK).record(),
        part(22, 21, 4, 0, 2 * CHUNK).record(),
        Part {
            start: 2000,
            ..part(23, 21, 2, 1, 2 * CHUNK)
        }
        .record(),
    ]);
    assert_eq!(
        segments(&only_volume(stripes, &[2, 3, 4])),
        [(
            0,
            4 * CHUNK,
            Mapping::StripedCopies {
                chunk: CHUNK * 512,
                copies: 2,
                columns: vec![at(0, 65), at(2, 65), at(1, 65), at(0, 2000)],
            }
        )]
    );
}

#[test]
fn raid5_with_a_missing_disk() {
    assert_eq!(
        segments(&only_volume(raid5(), &[4, 2])),
        [(
            0,
            4 * CHUNK,
            Mapping::Parity {
                chunk: CHUNK * 512,
                layout: ParityLayout::LeftSymmetric,
                first_stripe: 0,
                columns: vec![at(1, 65), None, at(0, 65)],
            }
        )]
    );
}

#[test]
fn raid5_column_on_two_partitions_keeps_the_rotation() {
    let mut records = raid5();
    records.truncate(4);
    records.extend([
        volume(VOLUME, "raid5", 1, 4 * CHUNK),
        component(11, VOLUME, 3, 4, Some((CHUNK, 3))),
        part(12, 11, 2, 0, CHUNK).record(),
        Part {
            start: 2000,
            column_offset: CHUNK,
            ..part(15, 11, 2, 0, CHUNK)
        }
        .record(),
        part(13, 11, 3, 1, 2 * CHUNK).record(),
        part(14, 11, 4, 2, 2 * CHUNK).record(),
    ]);
    let parity = |first_stripe, columns| Mapping::Parity {
        chunk: CHUNK * 512,
        layout: ParityLayout::LeftSymmetric,
        first_stripe,
        columns,
    };
    assert_eq!(
        segments(&only_volume(records, &[2, 3, 4])),
        [
            (
                0,
                2 * CHUNK,
                parity(0, vec![at(0, 65), at(1, 65), at(2, 65)])
            ),
            (
                2 * CHUNK,
                2 * CHUNK,
                parity(1, vec![at(0, 2000), at(1, 65 + CHUNK), at(2, 65 + CHUNK)])
            ),
        ]
    );
}

#[test]
fn disk_group_record_of_revision_4() {
    let mut records = simple();
    records[0] = group4();
    assert_eq!(only_volume(records, &[2]).name, "TEST-Dg0/Volume10");
}

/// An open change that replaces a volume of 1000 sectors by one of 2000.
fn resize(status: u8) -> Group {
    let mut group = Group::new(vec![
        group4(),
        disk4(2),
        component(11, VOLUME, 2, 1, None),
        with_status(volume(VOLUME, "gen", 1, 1000), 1),
        with_status(part(12, 11, 2, 0, 1000).record(), 1),
        with_status(volume(VOLUME, "gen", 1, 2000), 2),
        with_status(part(12, 11, 2, 0, 2000).record(), 2),
    ]);
    group.status = status;
    group.counts = [[1, 1, 1, 1]; 2];
    group.sequences = [9, 10];
    group
}

#[test]
fn only_a_change_with_a_commit_applies() {
    for (status, state, sequence, sectors) in [
        (2, DatabaseState::Change, 9, 1000),
        (3, DatabaseState::Commit, 10, 2000),
        (4, DatabaseState::Abort, 9, 1000),
    ] {
        let disk = member(&resize(status).mbr_disk(2));
        assert_eq!((disk.state(), disk.sequence()), (state, sequence));
        let mapped = volumes(&[disk]).expect("a readable group");
        assert_eq!(mapped[0].map.length(), sectors * 512);
    }
}

#[test]
fn newest_database_wins() {
    let old = Group::new(simple());
    let mut records = simple();
    records[4] = volume(VOLUME, "gen", 1, 900);
    let mut new = Group::new(records);
    new.sequences = [11, 11];
    let members = [
        member(&old.mbr_disk(2)),
        member(&new.mbr_disk(3)),
        member(&old.mbr_disk(4)),
    ];
    let mapped = volumes(&members).expect("a readable group");
    assert_eq!(segments(&mapped[0]), [(0, 900, Mapping::Linear(at(0, 65)))]);

    // A higher number does not help a database that says that it is stale.
    new.status = 6;
    let members = [member(&new.mbr_disk(3)), member(&old.mbr_disk(2))];
    let mapped = volumes(&members).expect("a readable group");
    assert_eq!(mapped[0].map.length(), 1000 * 512);
    assert!(matches!(
        volumes(&members[..1]),
        Err(LdmError::NoCurrentDatabase)
    ));
}

#[test]
fn old_copies_are_not_used() {
    let first_column =
        |records, disks: &[u8]| segments(&only_volume(records, disks))[0].2.columns()[0];
    let mut stale = mirror();
    stale[5] = component_in_state("STALE", 11, VOLUME, 2, 1, None);
    assert_eq!(first_column(stale.clone(), &[2, 3]), None);
    assert_eq!(first_column(stale.clone(), &[2]), None);
    // If no copy is current, each one stays.
    stale[6] = component_in_state("STALE", 21, VOLUME, 2, 1, None);
    assert_eq!(first_column(stale, &[2, 3]), at(0, 65));

    let mut detached = raid5();
    detached[1] = disk4_with_flags(2, 0x200);
    assert_eq!(first_column(detached, &[2, 3, 4]), None);

    // The disk was away when the database changed.
    let old = Group::new(mirror());
    let mut new = old.clone();
    new.sequences = [10, 10];
    let members = [member(&old.mbr_disk(2)), member(&new.mbr_disk(3))];
    let mapped = volumes(&members).expect("a readable group");
    assert_eq!(
        segments(&mapped[0])[0].2,
        Mapping::Mirrored(vec![None, at(1, 65)])
    );
}

#[test]
fn backup_header_replaces_a_damaged_one() {
    let mut disk = Group::new(simple()).mbr_disk(2);
    put(&mut disk, MBR_HEADERS[0] + 0x30, b"damaged");
    assert_eq!(member(&disk).disk_name(), Some("Disk2"));
}

#[test]
fn unsupported_volume_does_not_hide_the_others() {
    let mut records = simple();
    records.extend([
        volume(30, "gen", 1, 1000),
        component(31, 30, 9, 1, None),
        part(32, 31, 2, 0, 1000).record(),
    ]);
    let group = Group::new(records);
    let members = [member(&group.mbr_disk(2))];
    assert_eq!(volumes(&members).expect("a readable group").len(), 1);
    let refused = unsupported_volumes(&members).expect("a readable group");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].name, "TEST-Dg0/Volume30");
    assert!(matches!(refused[0].error, LdmError::Layout(_)));
}

#[test]
fn incomplete_record_shows_in_the_count() {
    let mut disk = Group::new(simple()).mbr_disk(2);
    // The builder puts the last slot of the long record before its first one.
    let long = (MBR_DATABASE + 512..MBR_DATABASE + MIB / 2)
        .step_by(128)
        .find(|&slot| disk[slot + 12..slot + 16] == [0, 0, 0, 2])
        .expect("a record with two slots");
    put(&mut disk, long + 12, &[0; 4]);
    assert!(matches!(
        crate::support::read(&disk),
        Err(LdmError::RecordCount {
            structure: Structure::Disk,
            expected: 3,
            found: 2
        })
    ));
}
