use super::*;
use support::{mapping, stripe, validate};

mod support;

#[test]
fn single_mapping_preserves_relative_offset() {
    let chunk = mapping(0, 0, alloc::vec![stripe(7, 0x20_0000)]);
    validate(&chunk).expect("single chunk");
    let mapped = chunk.map(0x12_3456, 4096).expect("map");

    assert_eq!(mapped.length, 4096);
    assert_eq!(
        mapped.locations,
        alloc::vec![PhysicalLocation {
            device_id: 7,
            device_uuid: [0; 16],
            offset: 0x22_3456
        }]
    );
}

#[test]
fn raid1_exposes_every_replica() {
    let chunk = mapping(
        PROFILE_RAID1,
        0,
        alloc::vec![stripe(1, 0x20_0000), stripe(2, 0x30_0000)],
    );
    validate(&chunk).expect("raid1 chunk");
    let mapped = chunk.map(0x11_0000, 512).expect("map");

    assert_eq!(
        mapped.locations,
        alloc::vec![
            PhysicalLocation {
                device_id: 1,
                device_uuid: [0; 16],
                offset: 0x21_0000
            },
            PhysicalLocation {
                device_id: 2,
                device_uuid: [0; 16],
                offset: 0x31_0000
            }
        ]
    );
}

#[test]
fn raid0_interleaves_at_stripe_boundaries() {
    let chunk = mapping(
        PROFILE_RAID0,
        0,
        alloc::vec![stripe(1, 0x20_0000), stripe(2, 0x30_0000)],
    );
    validate(&chunk).expect("raid0 chunk");

    let first = chunk.map(0x10_8000, 0x1_0000).expect("first");
    assert_eq!(first.length, 0x8000);
    assert_eq!(first.locations[0].device_id, 1);
    assert_eq!(first.locations[0].offset, 0x20_8000);

    let second = chunk.map(0x11_0000, 0x1_0000).expect("second");
    assert_eq!(second.locations[0].device_id, 2);
    assert_eq!(second.locations[0].offset, 0x30_0000);

    let third = chunk.map(0x12_0000, 0x1_0000).expect("third");
    assert_eq!(third.locations[0].device_id, 1);
    assert_eq!(third.locations[0].offset, 0x21_0000);
}

#[test]
fn single_device_raid0_maps_like_one_data_stripe() {
    let chunk = mapping(PROFILE_RAID0, 0, alloc::vec![stripe(1, 0x20_0000)]);
    validate(&chunk).expect("one-stripe raid0");

    let mapped = chunk.map(0x11_0000, 4096).expect("map");
    assert_eq!(mapped.locations[0].device_id, 1);
    assert_eq!(mapped.locations[0].offset, 0x21_0000);
}

#[test]
fn raid10_groups_replicas_per_data_stripe() {
    let chunk = mapping(
        PROFILE_RAID10,
        2,
        alloc::vec![
            stripe(1, 0x20_0000),
            stripe(2, 0x30_0000),
            stripe(3, 0x40_0000),
            stripe(4, 0x50_0000),
        ],
    );
    validate(&chunk).expect("raid10 chunk");

    let first = chunk.map(0x10_0000, 4096).expect("first");
    assert_eq!(
        first
            .locations
            .iter()
            .map(|location| location.device_id)
            .collect::<Vec<_>>(),
        [1, 2]
    );
    let second = chunk.map(0x11_0000, 4096).expect("second");
    assert_eq!(
        second
            .locations
            .iter()
            .map(|location| location.device_id)
            .collect::<Vec<_>>(),
        [3, 4]
    );
}

#[test]
fn raid5_skips_rotating_parity_stripes() {
    let chunk = mapping(
        PROFILE_RAID5,
        0,
        alloc::vec![
            stripe(1, 0x20_0000),
            stripe(2, 0x30_0000),
            stripe(3, 0x40_0000),
        ],
    );
    validate(&chunk).expect("structurally valid raid5");

    let first = chunk.map(0x10_0000, 4096).expect("first data stripe");
    assert_eq!(first.locations[0].device_id, 1);
    assert_eq!(first.locations[0].offset, 0x20_0000);
    let first_recovery = first.raid56.expect("RAID5 recovery geometry");
    assert_eq!(first_recovery.target_data, 0);
    assert_eq!(
        first_recovery
            .stripes
            .iter()
            .map(|location| location.device_id)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );

    let second = chunk.map(0x11_0000, 4096).expect("second data stripe");
    assert_eq!(second.locations[0].device_id, 2);
    assert_eq!(second.locations[0].offset, 0x30_0000);

    let rotated = chunk.map(0x12_0000, 4096).expect("rotated parity");
    assert_eq!(rotated.locations[0].device_id, 2);
    assert_eq!(rotated.locations[0].offset, 0x31_0000);
    let rotated_recovery = rotated.raid56.expect("rotated RAID5 geometry");
    assert_eq!(
        rotated_recovery
            .stripes
            .iter()
            .map(|location| location.device_id)
            .collect::<Vec<_>>(),
        [2, 3, 1]
    );
}

#[test]
fn raid6_skips_both_rotating_parity_stripes() {
    let chunk = mapping(
        PROFILE_RAID6,
        0,
        alloc::vec![
            stripe(1, 0x20_0000),
            stripe(2, 0x30_0000),
            stripe(3, 0x40_0000),
            stripe(4, 0x50_0000),
        ],
    );
    validate(&chunk).expect("structurally valid raid6");

    let rotated = chunk.map(0x12_0000, 4096).expect("second full stripe");
    assert_eq!(rotated.locations[0].device_id, 2);
    assert_eq!(rotated.locations[0].offset, 0x31_0000);
    let recovery = rotated.raid56.expect("RAID6 recovery geometry");
    assert_eq!(recovery.replica_count(), 4);
    assert_eq!(recovery.forced_missing(0), None);
    assert_eq!(recovery.forced_missing(1), None);
    assert_eq!(recovery.forced_missing(2), Some(1));
    assert_eq!(recovery.forced_missing(3), Some(2));
    assert_eq!(
        recovery
            .stripes
            .iter()
            .map(|location| location.device_id)
            .collect::<Vec<_>>(),
        [2, 3, 4, 1]
    );
}

#[test]
fn profile_redundancy_controls_degraded_readability() {
    let nonredundant = mapping(PROFILE_RAID0, 0, alloc::vec![stripe(1, 0), stripe(2, 0)]);
    assert!(!nonredundant.is_readable_with(|stripe| stripe.device_id == 1));

    let mirrored = mapping(PROFILE_RAID1, 0, alloc::vec![stripe(1, 0), stripe(2, 0)]);
    assert!(mirrored.is_readable_with(|stripe| stripe.device_id == 1));

    let paired_mirrors = mapping(
        PROFILE_RAID10,
        2,
        alloc::vec![stripe(1, 0), stripe(2, 0), stripe(3, 0), stripe(4, 0)],
    );
    assert!(paired_mirrors.is_readable_with(|stripe| matches!(stripe.device_id, 1 | 3)));
    assert!(!paired_mirrors.is_readable_with(|stripe| matches!(stripe.device_id, 1 | 2)));

    let single_parity = mapping(
        PROFILE_RAID5,
        0,
        alloc::vec![stripe(1, 0), stripe(2, 0), stripe(3, 0)],
    );
    assert!(single_parity.is_readable_with(|stripe| stripe.device_id != 2));
    assert!(!single_parity.is_readable_with(|stripe| stripe.device_id == 1));

    let double_parity = mapping(
        PROFILE_RAID6,
        0,
        alloc::vec![stripe(1, 0), stripe(2, 0), stripe(3, 0), stripe(4, 0),],
    );
    assert!(double_parity.is_readable_with(|stripe| matches!(stripe.device_id, 1 | 4)));
    assert!(!double_parity.is_readable_with(|stripe| stripe.device_id == 1));
}

#[test]
fn fixed_replica_profiles_require_their_exact_stripe_counts() {
    for (profile, expected) in [
        (PROFILE_DUP, 2_usize),
        (PROFILE_RAID1, 2),
        (PROFILE_RAID1C3, 3),
        (PROFILE_RAID1C4, 4),
    ] {
        let valid = mapping(
            profile,
            0,
            (0..expected)
                .map(|index| stripe(u64::try_from(index + 1).expect("device ID"), 0x20_0000))
                .collect(),
        );
        validate(&valid).expect("exact replica count");

        let mut extra = valid;
        extra.stripes.push(stripe(99, 0x30_0000));
        assert!(matches!(
            validate(&extra),
            Err(BtrfsError::InvalidChunk { .. })
        ));
    }
}

#[test]
fn raid10_requires_pairs_of_sub_stripes() {
    let mut chunk = mapping(
        PROFILE_RAID10,
        3,
        alloc::vec![
            stripe(1, 0x20_0000),
            stripe(2, 0x30_0000),
            stripe(3, 0x40_0000),
        ],
    );
    assert!(validate(&chunk).is_err());

    chunk.sub_stripes = 2;
    assert!(validate(&chunk).is_err());
    chunk.stripes.push(stripe(4, 0x50_0000));
    validate(&chunk).expect("paired RAID10 stripes");
}

#[test]
fn chunk_geometry_and_type_flags_match_the_superblock() {
    let mut chunk = mapping(0, 0, alloc::vec![stripe(1, 0x20_0000)]);

    chunk.flags = 0;
    assert!(validate(&chunk).is_err());

    chunk.flags = TYPE_SYSTEM | TYPE_DATA;
    assert!(validate(&chunk).is_err());

    chunk.flags = TYPE_DATA | TYPE_METADATA;
    assert!(validate(&chunk).is_err());
    chunk
        .validate(4096, MIXED_GROUPS_INCOMPAT, 4096)
        .expect("mixed block group feature");

    chunk.logical += 1;
    assert!(chunk.validate(4096, MIXED_GROUPS_INCOMPAT, 4096).is_err());
    chunk.logical -= 1;
    assert!(chunk.validate(4096, MIXED_GROUPS_INCOMPAT, 8192).is_err());
}

#[test]
fn system_chunk_array_requires_on_disk_superblock_bounds() {
    assert!(matches!(
        parse_system_chunks(&[], 4096, 0),
        Err(BtrfsError::InvalidSystemChunkArraySize { actual: 0 })
    ));
    let oversized = alloc::vec![0_u8; crate::superblock::SYSTEM_CHUNK_ARRAY_CAPACITY + 1];
    assert!(matches!(
        parse_system_chunks(&oversized, 4096, 0),
        Err(BtrfsError::InvalidSystemChunkArraySize { .. })
    ));
}
