use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{Mapping, ParityLayout, Place, SecondParity, Segment, Syndrome};

use super::support::{
    EXTENT, HIDDEN, KIB, VISIBLE, extent, group, id, linear, map, member, members, raid, volume,
};
use crate::{LvmError, UnsupportedReason, unsupported_volumes, volumes};

const CHUNK: u64 = 16 * KIB;
const STRIPE: &str = "stripe_size = 32";

fn segment(start: u64, extents: u64, mapping: Mapping) -> Segment {
    Segment {
        start: start * EXTENT,
        length: extents * EXTENT,
        mapping,
    }
}

/// The segments of the only volume.
fn segments(disks: usize, logical_volumes: &str) -> Vec<Segment> {
    let volumes = map(disks, logical_volumes);
    assert_eq!(volumes.len(), 1);
    volumes[0].map.segments().to_vec()
}

fn reasons(disks: usize, logical_volumes: &str) -> Vec<(String, UnsupportedReason)> {
    let found = unsupported_volumes(&members(disks, logical_volumes)).expect("one group");
    found
        .into_iter()
        .map(|volume| (volume.name, volume.reason))
        .collect()
}

/// The places of extent 0 of image 0, extent 1 of image 1 and so on.
fn images(count: usize) -> Vec<Option<Place>> {
    (0..count).map(|disk| extent(disk, disk as u64)).collect()
}

#[test]
fn a_linear_volume_is_on_two_disks() {
    let text = volume("root", VISIBLE, &[(3, &linear(1, 5)), (2, &linear(0, 0))]);
    let volumes = map(2, &text);
    assert_eq!(volumes[0].name, "vg/root");
    let number: usize = "root".bytes().map(usize::from).sum();
    let expected = format!("LVM-{}{}", id('g', 0), id('v', number)).replace('-', "");
    assert_eq!(volumes[0].id.replace('-', ""), expected);
    assert_eq!(
        volumes[0].map.segments(),
        [
            segment(0, 3, Mapping::Linear(extent(1, 5))),
            segment(3, 2, Mapping::Linear(extent(0, 0))),
        ]
    );
}

#[test]
fn a_missing_disk_gives_no_place() {
    let text = group(
        1,
        3,
        &(volume("v", VISIBLE, &[(3, &linear(1, 5)), (2, &linear(0, 0))])
            + &raid("raid5_ls", 2, 3, 1, STRIPE)),
    );
    // Member 1 is away, and the others are in another order.
    let volumes = volumes(&[member(2, &text), member(0, &text)]).expect("one group");
    assert_eq!(
        volumes[0].map.segments(),
        [
            segment(0, 3, Mapping::Linear(None)),
            segment(3, 2, Mapping::Linear(extent(1, 0))),
        ]
    );
    let columns = volumes[1].map.segments()[0].mapping.columns();
    assert_eq!(columns, [extent(1, 0), None, extent(0, 2)]);
}

#[test]
fn stripes_have_their_chunk() {
    let fields = "type = \"striped\"\nstripe_count = 2\nstripe_size = 32\n\
                  stripes = [\"pv1\", 4, \"pv0\", 7]";
    let mapping = Mapping::Striped {
        chunk: CHUNK,
        columns: vec![extent(1, 4), extent(0, 7)],
    };
    let text = volume("v", VISIBLE, &[(6, fields)]);
    assert_eq!(segments(2, &text), [segment(0, 6, mapping)]);
}

#[test]
fn mirrors_have_the_same_bytes_on_each_column() {
    let old = volume(
        "v",
        VISIBLE,
        &[(
            2,
            "type = \"mirror\"\nmirror_count = 2\nmirrors = [\"a\", 0, \"b\", 0]",
        )],
    ) + &volume("a", HIDDEN, &[(2, &linear(0, 0))])
        + &volume("b", HIDDEN, &[(2, &linear(1, 1))]);
    for text in [old, raid("raid1", 2, 2, 2, "")] {
        let expected = segment(0, 2, Mapping::Mirrored(images(2)));
        assert_eq!(segments(2, &text), [expected]);
    }
}

#[test]
fn a_mirror_of_stripes_has_copies_next_to_each_other() {
    let stripes = |first: usize| {
        format!(
            "type = \"striped\"\nstripe_count = 2\nstripe_size = 32\n\
             stripes = [\"pv{first}\", 1, \"pv{}\", 2]",
            first + 1
        )
    };
    let text = |second: &str| {
        volume(
            "v",
            VISIBLE,
            &[(
                4,
                "type = \"mirror\"\nmirror_count = 2\nmirrors = [\"a\", 0, \"b\", 0]",
            )],
        ) + &volume("a", HIDDEN, &[(4, &stripes(0))])
            + &volume("b", HIDDEN, &[(4, second)])
    };
    let mapping = Mapping::StripedCopies {
        chunk: CHUNK,
        copies: 2,
        columns: vec![extent(0, 1), extent(2, 1), extent(1, 2), extent(3, 2)],
    };
    assert_eq!(segments(4, &text(&stripes(2))), [segment(0, 4, mapping)]);
    let other = stripes(2).replace("= 32", "= 64");
    assert_eq!(reasons(4, &text(&other))[0].1, UnsupportedReason::Nested);
}

#[test]
fn each_raid_type_has_its_layout() {
    use ParityLayout::{
        First, Last, LeftAsymmetric, LeftSymmetric, RightAsymmetric, RightSymmetric,
    };
    for level in ["raid0", "raid0_meta"] {
        let mut text = raid(level, 4, 2, 2, STRIPE).replace("device_count", "stripe_count");
        if level == "raid0" {
            text = text.replace("raids =", "raid0_lvs =");
        }
        let mapping = Mapping::Striped {
            chunk: CHUNK,
            columns: images(2),
        };
        assert_eq!(segments(2, &text), [segment(0, 4, mapping)], "{level}");
    }
    let mapping = Mapping::StripedCopies {
        chunk: CHUNK,
        copies: 2,
        columns: images(4),
    };
    let text = raid("raid10", 4, 4, 2, &format!("data_copies = 2\n{STRIPE}"));
    assert_eq!(segments(4, &text), [segment(0, 4, mapping)]);

    for (level, layout) in [
        ("raid4", First),
        ("raid5", LeftSymmetric),
        ("raid5_ls", LeftSymmetric),
        ("raid5_la", LeftAsymmetric),
        ("raid5_rs", RightSymmetric),
        ("raid5_ra", RightAsymmetric),
        ("raid5_n", Last),
    ] {
        let mapping = Mapping::Parity {
            chunk: CHUNK,
            layout,
            first_stripe: 0,
            columns: images(3),
        };
        let text = raid(level, 4, 3, 2, STRIPE);
        assert_eq!(segments(3, &text), [segment(0, 4, mapping)], "{level}");
    }
}

#[test]
fn each_double_parity_type_has_its_layout() {
    use ParityLayout::{Last, LeftAsymmetric, LeftSymmetric, RightAsymmetric, RightSymmetric};
    let by_column = Syndrome::ByColumn;
    let after_q = Syndrome::AfterQ;
    for (level, layout, second, syndrome, first_stripe) in [
        ("raid6", RightAsymmetric, SecondParity::AfterP, by_column, 0),
        (
            "raid6_zr",
            RightAsymmetric,
            SecondParity::AfterP,
            by_column,
            0,
        ),
        (
            "raid6_nr",
            LeftAsymmetric,
            SecondParity::AfterP,
            by_column,
            1,
        ),
        (
            "raid6_nc",
            LeftSymmetric,
            SecondParity::BeforeP,
            by_column,
            0,
        ),
        (
            "raid6_ls_6",
            LeftSymmetric,
            SecondParity::LastColumn,
            after_q,
            0,
        ),
        (
            "raid6_la_6",
            LeftAsymmetric,
            SecondParity::LastColumn,
            after_q,
            0,
        ),
        (
            "raid6_rs_6",
            RightSymmetric,
            SecondParity::LastColumn,
            after_q,
            0,
        ),
        (
            "raid6_ra_6",
            RightAsymmetric,
            SecondParity::LastColumn,
            after_q,
            0,
        ),
        ("raid6_n_6", Last, SecondParity::LastColumn, after_q, 0),
    ] {
        let mapping = Mapping::DoubleParity {
            chunk: CHUNK,
            layout,
            second,
            syndrome,
            first_stripe,
            columns: images(5),
        };
        let text = raid(level, 6, 5, 2, STRIPE);
        assert_eq!(segments(5, &text), [segment(0, 6, mapping)], "{level}");
    }
}

#[test]
fn error_and_zero_segments_have_no_disk() {
    let text = volume(
        "v",
        VISIBLE,
        &[(1, "type = \"zero\""), (2, "type = \"error\"")],
    );
    assert_eq!(
        segments(1, &text),
        [
            segment(0, 1, Mapping::Zero),
            segment(1, 2, Mapping::Linear(None))
        ]
    );
}

#[test]
fn images_in_pieces_split_the_map() {
    // Image 1 goes on at another place after its first extent, and image 2 is an
    // error segment there, as after `vgreduce --removemissing`.
    let text = raid("raid5_ls", 6, 3, 3, STRIPE)
        .replace(
            &volume("r_rimage_1", HIDDEN, &[(3, &linear(1, 1))]),
            &volume(
                "r_rimage_1",
                HIDDEN,
                &[(1, &linear(1, 1)), (2, &linear(0, 9))],
            ),
        )
        .replace(
            &volume("r_rimage_2", HIDDEN, &[(3, &linear(2, 2))]),
            &volume(
                "r_rimage_2",
                HIDDEN,
                &[(1, &linear(2, 2)), (2, "type = \"error\"")],
            ),
        );
    let parity = |first_stripe, columns| Mapping::Parity {
        chunk: CHUNK,
        layout: ParityLayout::LeftSymmetric,
        first_stripe,
        columns,
    };
    assert_eq!(
        segments(3, &text),
        [
            segment(0, 2, parity(0, images(3))),
            // One extent of a column has four chunks.
            segment(2, 4, parity(4, vec![extent(0, 1), extent(0, 9), None])),
        ]
    );
}

#[test]
fn pieces_that_go_on_do_not_split_the_map() {
    let text = raid("raid1", 2, 2, 2, "").replace(
        &volume("r_rimage_1", HIDDEN, &[(2, &linear(1, 1))]),
        &volume(
            "r_rimage_1",
            HIDDEN,
            &[(1, &linear(1, 1)), (1, &linear(1, 2))],
        ),
    );
    assert_eq!(
        segments(2, &text),
        [segment(0, 2, Mapping::Mirrored(images(2)))]
    );
}

#[test]
fn an_image_that_is_out_of_date_has_no_place() {
    let text = raid("raid1", 2, 2, 2, "");
    let rebuild = text.replacen(
        &format!(
            "r_rimage_1 {{\nid = \"{}\"\nstatus = [",
            id('v', "r_rimage_1".bytes().map(usize::from).sum())
        ),
        &format!(
            "r_rimage_1 {{\nid = \"{}\"\nstatus = [\"REBUILD\", ",
            id('v', 1)
        ),
        1,
    );
    assert_ne!(text, rebuild);
    let expected = Mapping::Mirrored(vec![extent(0, 0), None]);
    assert_eq!(segments(2, &rebuild), [segment(0, 2, expected.clone())]);

    // LVM sets this flag if the group changed while the disk was away. A volume
    // without copies has no better bytes.
    let text = text + &volume("v", VISIBLE, &[(1, &linear(1, 9))]);
    let missing = group(1, 2, &text).replace(
        "device = \"/dev/sd1\"\nstatus = [\"ALLOCATABLE\"]\nflags = []",
        "device = \"/dev/sd1\"\nstatus = [\"ALLOCATABLE\"]\nflags = [\"MISSING\"]",
    );
    let volumes = volumes(&[member(0, &missing), member(1, &missing)]).expect("one group");
    assert_eq!(volumes[0].map.segments(), [segment(0, 2, expected)]);
    assert_eq!(
        volumes[1].map.segments(),
        [segment(0, 1, Mapping::Linear(extent(1, 9)))]
    );
}

#[test]
fn a_move_reads_from_its_source() {
    let text = volume(
        "v",
        VISIBLE,
        &[
            (1, &linear(0, 0)),
            (
                2,
                "type = \"striped\"\nstripe_count = 1\nstripes = [\"pvmove0\", 1]",
            ),
        ],
    ) + &volume(
        "pvmove0",
        r#""READ", "WRITE", "PVMOVE", "LOCKED""#,
        &[(
            3,
            "type = \"mirror\"\nmirror_count = 2\nextents_moved = 0\nmirrors = [\"pv0\", 5, \"pv1\", 8]",
        )],
    );
    assert_eq!(
        segments(2, &text),
        [
            segment(0, 1, Mapping::Linear(extent(0, 0))),
            segment(1, 2, Mapping::Linear(extent(0, 6))),
        ]
    );
}

#[test]
fn a_copy_of_a_disk_that_is_too_short_loses_its_last_extents() {
    let text = group(1, 1, &volume("v", VISIBLE, &[(4, &linear(0, 2))]));
    let mut image = super::support::Disk::new(0, &text).image();
    image.truncate(usize::try_from(extent(0, 4).expect("a place").offset + 100).expect("small"));
    let member = super::support::read(&image)
        .expect("no error")
        .expect("a member");
    assert_eq!(
        volumes(&[member]).expect("one group")[0].map.segments(),
        [
            segment(0, 2, Mapping::Linear(extent(0, 2))),
            segment(2, 2, Mapping::Linear(None)),
        ]
    );
}

#[test]
fn the_newest_text_wins() {
    let old = group(1, 2, &volume("old", VISIBLE, &[(1, &linear(0, 0))]));
    let new = group(2, 1, &volume("new", VISIBLE, &[(1, &linear(0, 0))]));
    for members in [
        [member(0, &new), member(1, &old)],
        [member(1, &old), member(0, &new)],
    ] {
        let volumes = volumes(&members).expect("one group");
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].name, "vg/new");
    }
    let other = new.replace(&id('g', 0), &id('g', 1));
    let error = volumes(&[member(0, &other), member(1, &old)]).expect_err("two groups");
    assert!(matches!(error, LvmError::MixedGroups));
}

#[test]
fn unsupported_types_do_not_harm_the_others() {
    let text = [
        ("thin", UnsupportedReason::Thin),
        ("thin-pool", UnsupportedReason::Thin),
        ("cache", UnsupportedReason::Cache),
        ("cache-pool", UnsupportedReason::Cache),
        ("writecache", UnsupportedReason::WriteCache),
        ("vdo", UnsupportedReason::Vdo),
        ("vdo-pool", UnsupportedReason::Vdo),
        ("integrity", UnsupportedReason::Integrity),
        ("other+FLAG", UnsupportedReason::UnknownType),
    ]
    .map(|(level, reason)| {
        let name = level.replace('+', "_");
        (
            volume(&name, VISIBLE, &[(1, &format!("type = \"{level}\""))]),
            (format!("vg/{name}"), reason),
        )
    });
    let (volumes, expected): (Vec<_>, Vec<_>) = text.into_iter().unzip();
    let volumes = volumes.concat() + &volume("good", VISIBLE, &[(1, &linear(0, 0))]);
    assert_eq!(map(1, &volumes)[0].name, "vg/good");
    assert_eq!(reasons(1, &volumes), expected);

    let reshaped = raid("raid5_ls", 4, 3, 2, &format!("{STRIPE}\ndata_offset = 0"));
    let expected = (String::from("vg/r"), UnsupportedReason::Reshape);
    assert_eq!(reasons(3, &reshaped), [expected]);
}

#[test]
fn a_snapshot_is_not_a_volume_but_its_origin_is() {
    let parts = |store: &str| {
        volume("origin", VISIBLE, &[(1, &linear(0, 0))])
            + &volume("snap", HIDDEN, &[(1, &linear(0, 1))])
            + &volume(
                "snapshot0",
                VISIBLE,
                &[(
                    1,
                    &format!(
                        "type = \"snapshot\"\nchunk_size = 8\norigin = \"origin\"\n{store} = \"snap\""
                    ),
                )],
            )
    };
    let text = parts("cow_store");
    assert_eq!(map(1, &text)[0].name, "vg/origin");
    assert_eq!(
        reasons(1, &text),
        [("vg/snap".to_string(), UnsupportedReason::Snapshot)]
    );
    let merging = reasons(1, &parts("merging_store"));
    assert_eq!(merging[0].1, UnsupportedReason::SnapshotMerge);
    assert_eq!(merging[1].1, UnsupportedReason::Snapshot);
}

#[test]
fn hostile_segments_harm_only_their_volume() {
    let good = volume("good", VISIBLE, &[(1, &linear(0, 0))]);
    let of =
        |name: &str| format!("type = \"striped\"\nstripe_count = 1\nstripes = [\"{name}\", 0]");
    let damaged = UnsupportedReason::Damaged;
    for (text, reason) in [
        (volume("v", VISIBLE, &[]), damaged),
        (volume("v", VISIBLE, &[(0, &linear(0, 0))]), damaged),
        (volume("v", VISIBLE, &[(2, &linear(0, 63))]), damaged),
        (
            volume("v", VISIBLE, &[(1, &linear(0, i64::MAX.cast_unsigned()))]),
            damaged,
        ),
        (volume("v", VISIBLE, &[(1, &linear(7, 0))]), damaged),
        (
            volume(
                "v",
                VISIBLE,
                &[(1 << 46, "type = \"zero\""), (1 << 46, "type = \"zero\"")],
            ),
            damaged,
        ),
        (volume("v", VISIBLE, &[(1, &of("v"))]), damaged),
        (volume("v", VISIBLE, &[(2, &of("good"))]), damaged),
        (
            volume(
                "v",
                VISIBLE,
                &[(
                    1,
                    "type = \"striped\"\nstripe_count = 9\nstripes = [\"pv0\", 0]",
                )],
            ),
            damaged,
        ),
        (
            volume(
                "v",
                VISIBLE,
                &[(
                    1,
                    "type = \"striped\"\nstripe_count = 2\nstripe_size = 0\nstripes = [\"pv0\", 0, \"pv0\", 1]",
                )],
            ),
            damaged,
        ),
        (
            volume(
                "v",
                VISIBLE,
                &[(
                    1,
                    "type = \"striped\"\nstripe_count = 2\nstripe_size = 9000000000000000\nstripes = [\"pv0\", 0, \"pv0\", 1]",
                )],
            ),
            damaged,
        ),
        (raid("raid5_ls", 2, 1, 2, STRIPE), damaged),
        (raid("raid6_zr", 2, 2, 2, STRIPE), damaged),
        (raid("raid6_zr", 2, 3, 2, STRIPE), damaged),
        (raid("raid10", 2, 3, 2, STRIPE), damaged),
        (raid("raid1", 2, 2, 1, ""), damaged),
        (
            raid("raid1", 2, 2, 2, "").replace("\"r_rimage_0\"", "\"r\""),
            UnsupportedReason::Nested,
        ),
    ] {
        let text = good.clone() + &text;
        assert_eq!(map(3, &text)[0].name, "vg/good");
        let found = reasons(3, &text);
        assert_eq!(found.len(), 1, "{text}");
        assert_eq!(found[0].1, reason, "{text}");
    }
    let gap = volume("v", VISIBLE, &[(1, &linear(0, 0)), (1, &linear(0, 1))])
        .replace("start_extent = 1", "start_extent = 2");
    assert_eq!(reasons(1, &gap)[0].1, damaged);
}

#[test]
fn volumes_in_volumes_do_not_take_forever() {
    let mut text = volume("v0", HIDDEN, &[(1, &linear(0, 0))]);
    let mut extents = 1;
    for level in 1..6 {
        let fields = format!(
            "type = \"striped\"\nstripe_count = 1\nstripes = [\"v{}\", 0]",
            level - 1
        );
        let segments = vec![(extents, fields.as_str()); 64];
        text += &volume(&format!("v{level}"), VISIBLE, &segments);
        extents *= 64;
    }
    let found = reasons(1, &text);
    assert_eq!(
        found.last().expect("the last volume").1,
        UnsupportedReason::TooComplex
    );
    assert_eq!(map(1, &text)[0].name, "vg/v1");
}
