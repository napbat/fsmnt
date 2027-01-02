use alloc::string::ToString;
use alloc::vec;

use super::support::{
    AREA, DATA, Disk, EXTENT, EXTENTS, VISIBLE, extent, group, id, linear, member, raid, read,
    seal_area, seal_label, volume,
};
use crate::error::{AreaFault, LabelFault, LvmError, TextError, TextFault};
use crate::io::Cursor;
use crate::{DataArea, Member, NO_GROUP, volumes};

fn text(sequence: u32, disks: usize) -> alloc::string::String {
    group(
        sequence,
        disks,
        &volume("v", VISIBLE, &[(2, &linear(0, 3))]),
    )
}

#[test]
fn a_member_gives_its_names_and_sizes() {
    let member = member(0, &text(4, 2));
    assert_eq!(member.uuid().to_string(), id('p', 0));
    assert_eq!(member.label_sector(), 1);
    assert_eq!(member.device_size(), DATA + EXTENT * EXTENTS);
    let area = DataArea {
        offset: DATA,
        length: 0,
    };
    assert_eq!(member.data_areas(), [area]);
    assert_eq!(
        (member.metadata_areas(), member.damaged_metadata_areas()),
        (1, 0)
    );
    assert!(member.in_use());
    let own = member
        .physical_volume()
        .expect("the member is in the group");
    assert_eq!((own.name(), own.device()), ("pv0", Some("/dev/sd0")));
    assert!(!own.is_missing());
    let group = member.volume_group().expect("a group");
    assert_eq!(
        (group.name(), group.sequence(), group.extent_size()),
        ("vg", 4, EXTENT)
    );
    let volume = &group.logical_volumes()[0];
    assert_eq!(
        (volume.name(), volume.level(), volume.size()),
        ("v", "linear", 2 * EXTENT)
    );
    assert!(volume.is_visible());
}

#[test]
fn other_disks_are_not_members() {
    for length in [0, 511, 512, 1000, 4096, 1 << 20] {
        assert!(read(vec![0; length]).expect("no error").is_none());
        assert!(read(vec![0xff; length]).expect("no error").is_none());
    }
    let mut other_type = Disk::new(0, &text(1, 1)).image();
    other_type[536..544].copy_from_slice(b"LVM1 001");
    assert!(read(other_type).expect("no error").is_none());
}

#[test]
fn a_damaged_label_is_an_error() {
    let good = Disk::new(0, &text(1, 1)).image();
    let fault = |change: fn(&mut [u8]), seal: bool| {
        let mut image = good.clone();
        change(&mut image);
        if seal {
            seal_label(&mut image);
        }
        match read(image) {
            Err(LvmError::Label(fault)) => fault,
            other => panic!("unexpected result: {other:?}"),
        }
    };
    assert_eq!(fault(|image| image[600] ^= 1, false), LabelFault::Checksum);
    assert_eq!(fault(|image| image[520] = 2, true), LabelFault::Sector);
    assert_eq!(
        fault(|image| image[532..536].fill(0xff), true),
        LabelFault::Layout
    );
    assert_eq!(
        fault(
            |image| image[532..534].copy_from_slice(&480_u16.to_le_bytes()),
            true
        ),
        LabelFault::Layout
    );
    // The lists have no end.
    assert_eq!(
        fault(|image| image[616..1024].fill(1), true),
        LabelFault::Layout
    );
    assert_eq!(fault(|image| image[544] = b'/', true), LabelFault::Uuid);
}

#[test]
fn a_damaged_area_is_an_error() {
    let good = Disk::new(0, &text(1, 1)).image();
    let fault = |at: usize, value: u64| {
        let mut image = good.clone();
        image[AREA + at..AREA + at + 8].copy_from_slice(&value.to_le_bytes());
        seal_area(&mut image);
        match read(image) {
            Err(LvmError::Area { offset, fault }) if offset == AREA as u64 => fault,
            other => panic!("unexpected result: {other:?}"),
        }
    };
    assert_eq!(fault(4, 0), AreaFault::Magic);
    assert_eq!(fault(20, 2), AreaFault::Version);
    assert_eq!(fault(24, 0), AreaFault::Geometry);
    assert_eq!(fault(32, 512), AreaFault::Geometry);
    assert_eq!(fault(32, u64::MAX), AreaFault::Geometry);
    assert_eq!(fault(40, 4), AreaFault::TextLocation);
    assert_eq!(fault(40, u64::MAX), AreaFault::TextLocation);
    assert_eq!(fault(48, 0), AreaFault::TextLocation);
    assert_eq!(fault(48, u64::MAX), AreaFault::TextLocation);
    assert_eq!(fault(48, 100), AreaFault::TextChecksum);

    let mut image = good.clone();
    image[AREA + 300] = 1;
    let error = read(image).expect_err("the checksum is wrong");
    assert!(matches!(
        error,
        LvmError::Area {
            fault: AreaFault::HeaderChecksum,
            ..
        }
    ));

    // The area says that it has terabytes.
    let mut image = good;
    image[AREA + 32..AREA + 40].copy_from_slice(&(1_u64 << 50).to_le_bytes());
    image[AREA + 48..AREA + 56].copy_from_slice(&(1_u64 << 40).to_le_bytes());
    seal_area(&mut image);
    let error = read(image).expect_err("the text is too long");
    assert!(matches!(
        error,
        LvmError::Area {
            fault: AreaFault::TextSize,
            ..
        }
    ));
}

#[test]
fn hostile_group_fields_are_an_error() {
    let good = text(1, 1);
    for (from, to, fault) in [
        ("version = 1", "version = 2", TextFault::NoGroup),
        ("vg {", "\"../x\" {", TextFault::NoGroup),
        (
            "extent_size = 128",
            "extent_size = 0",
            TextFault::Field("extent_size"),
        ),
        (
            "extent_size = 128",
            "extent_size = 9223372036854775807",
            TextFault::Field("extent_size"),
        ),
        (
            "pe_count = 64",
            "pe_count = 9223372036854775807",
            TextFault::Field("pe_count"),
        ),
        (
            "pe_start = 256",
            "pe_start = -1",
            TextFault::Field("pe_start"),
        ),
        ("seqno = 1", "", TextFault::Field("seqno")),
        ("id = \"g", "id = \"/", TextFault::Field("id")),
        ("v {", "\"a/b\" {", TextFault::Field("logical_volumes")),
    ] {
        let changed = good.replacen(from, to, 1);
        assert_ne!(changed, good, "{from}");
        match read(Disk::new(0, &changed).image()) {
            Err(LvmError::Text(error)) => assert_eq!(error, TextError { line: 0, fault }),
            other => panic!("unexpected result for {to}: {other:?}"),
        }
    }
}

#[test]
fn the_text_goes_round_the_buffer() {
    let text = text(1, 1);
    for before_end in [1, 511, text.len() - 1] {
        let mut disk = Disk::new(0, &text);
        disk.area_size = 8192;
        disk.text = Some((text.clone(), disk.area_size - before_end));
        let member = read(disk.image()).expect("no error").expect("a member");
        assert_eq!(volumes(&[member]).expect("one group").len(), 1);
    }
}

#[test]
fn one_good_area_is_enough() {
    const SECOND: usize = 65536;
    let mut image = Disk::new(0, &text(1, 1)).image();
    let newer = Disk::new(0, &text(2, 1)).image();
    image.copy_within(AREA..AREA + 8192, SECOND);
    image[SECOND..SECOND + 8192].copy_from_slice(&newer[AREA..AREA + 8192]);
    image[SECOND + 24..SECOND + 32].copy_from_slice(&(SECOND as u64).to_le_bytes());
    let sum = crate::checksum::checksum(&[&image[SECOND + 4..SECOND + 512]]);
    image[SECOND..SECOND + 4].copy_from_slice(&sum.to_le_bytes());
    // The list of areas is after the size and the list of data areas.
    image[512 + 120..512 + 128].copy_from_slice(&(SECOND as u64).to_le_bytes());
    image[512 + 128..512 + 136].copy_from_slice(&8192_u64.to_le_bytes());
    image[512 + 136..512 + 168].fill(0);
    seal_label(&mut image);

    let sequence = |image: &[u8]| {
        let member = read(image.to_vec()).expect("no error").expect("a member");
        let group = member.volume_group().expect("a group");
        (group.sequence(), member.damaged_metadata_areas())
    };
    assert_eq!(sequence(&image), (2, 0), "the newest text wins");
    image[SECOND] ^= 1;
    assert_eq!(sequence(&image), (1, 1));
    image[AREA] ^= 1;
    assert!(read(image).is_err());
}

#[test]
fn a_member_without_text_is_found_by_its_identifier() {
    let without_area = Disk {
        text: None,
        ..Disk::new(1, "")
    }
    .image();
    let mut ignored = Disk::new(1, &text(1, 2)).image();
    ignored[AREA + 60] = 1;
    seal_area(&mut ignored);
    let first = member(
        0,
        &group(1, 2, &volume("v", VISIBLE, &[(2, &linear(1, 3))])),
    );
    for image in [without_area, ignored] {
        let second = read(image).expect("no error").expect("a member");
        assert_eq!(second.group(), NO_GROUP);
        assert!(second.in_use() && second.volume_group().is_none());
        assert!(first.lists(&second) && !second.lists(&first));
        let alone = volumes(core::slice::from_ref(&second)).expect("no group");
        assert_eq!(alone.len(), 0);
        let volumes = volumes(&[second, first.clone()]).expect("one group");
        let columns = volumes[0].map.segments()[0].mapping.columns();
        assert_eq!(columns, [extent(0, 3)]);
    }
    assert_ne!(first.group(), NO_GROUP);
}

#[test]
fn changed_text_gives_no_panic() {
    let volumes_text = raid("raid6_zr", 6, 5, 2, "stripe_size = 32")
        + &volume("v", VISIBLE, &[(1, &linear(0, 9)), (2, &linear(1, 9))]);
    let text = group(1, 5, &volumes_text);
    let mut image = Disk::new(0, &text).image();
    let length = image.len() as u64;
    let start = AREA + 512;
    for at in 0..text.len() {
        let original = image[start + at];
        for byte in [b'9', b'"', b'{', b'}', 0] {
            image[start + at] = byte;
            let sum = crate::checksum::checksum(&[&image[start..start + text.len()]]);
            image[AREA + 56..AREA + 60].copy_from_slice(&sum.to_le_bytes());
            seal_area(&mut image);
            let result = Member::read(&mut Cursor::new(image.as_slice()), length, 4096);
            if let Ok(Some(member)) = result {
                let mapped = volumes(core::slice::from_ref(&member)).expect("one group");
                assert!(mapped.len() <= 7);
            }
        }
        image[start + at] = original;
    }
}
