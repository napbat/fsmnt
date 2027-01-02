//! Which disks belong to a pool, and which copy of a database counts.

use std::sync::Arc;

use fsmnt_testkit::write_mbr_partition_entry;
use nt_storage_spaces::{Disk, Feature, Member, SpacesError, Structure, volumes};

use crate::support::disk::{POOL_TYPE, Sparse};
use crate::support::pool::{Builder, DATABASE, KIB, MIB, PARTITION, content, mirror, simple};
use crate::support::record::{Column, Record, Store};
use crate::support::{check_content, open, read_member};

/// A pool of `disks` disks with one virtual disk, and its bytes.
fn pool(disks: u32) -> (Builder, u32, Vec<u8>) {
    let mut pool = Builder::new(disks);
    let id = pool.add(mirror(2, 1, 64 * KIB), 2 * MIB);
    let data = content(1, 2 * MIB);
    pool.write(id, 0, &data);
    (pool, id, data)
}

/// A small number in a record is its length and one byte.
fn byte(id: u32) -> u8 {
    u8::try_from(id).expect("a small number")
}

fn renamed(pool: &mut Builder, id: u32, sequence: u64) -> Store {
    pool.find(id).name = format!("name {sequence}");
    Store {
        sequences: [sequence, sequence],
        ..pool.store()
    }
}

#[test]
fn other_disks_have_no_pool() {
    let read = |disk: &Sparse| read_member(disk).expect("a disk without a pool");
    assert!(read(&Sparse::new(0, 512)).is_none());
    let mut disk = Sparse::new(64 * MIB, 512);
    assert!(read(&disk).is_none());
    let mut mbr = [0; 512];
    write_mbr_partition_entry(&mut mbr[446..], 7, 2048, 4096);
    mbr[510..].copy_from_slice(&[0x55, 0xAA]);
    disk.write(0, &mbr);
    assert!(read(&disk).is_none());
    mbr[450] = 0xE7;
    disk.write(0, &mbr);
    assert!(matches!(
        read_member(&disk),
        Err(SpacesError::Unsupported(Feature::MbrPartition))
    ));
    for sector_size in [0, 256, 513, 1 << 17] {
        assert!(matches!(
            Member::read(&disk, disk.length(), sector_size),
            Err(SpacesError::SectorSize(_))
        ));
    }
}

#[test]
fn a_pool_partition_needs_a_good_header() {
    let disk = pool(2).0.finish().remove(0);
    let changed = |change: &dyn Fn(&mut Sparse)| {
        let mut disk = Sparse::clone(&disk);
        change(&mut disk);
        read_member(&disk).expect_err("a damaged header")
    };
    assert!(matches!(
        changed(&|disk| disk.write(PARTITION, &[0; 8])),
        SpacesError::Missing(Structure::DiskHeader)
    ));
    assert!(matches!(
        changed(&|disk| disk.write(PARTITION + 0x100, &[1])),
        SpacesError::Checksum(Structure::DiskHeader)
    ));
    let error = changed(&|disk| {
        let mut header = disk.read(PARTITION, 512);
        header[9] = 4;
        crate::support::record::seal(&mut header);
        disk.write(PARTITION, &header);
    });
    assert!(matches!(
        error,
        SpacesError::Version {
            structure: Structure::DiskHeader,
            version: 4
        }
    ));
    assert!(matches!(
        changed(&|disk| disk.write_gpt(&POOL_TYPE, PARTITION, 1 << 40)),
        SpacesError::Malformed {
            structure: Structure::DiskHeader,
            ..
        }
    ));
}

#[test]
fn the_newest_database_counts() {
    let (mut pool, id, data) = pool(3);
    let old = renamed(&mut pool, id, 5);
    let new = renamed(&mut pool, id, 6);
    let stores = [old.clone(), new.clone(), new.clone()];
    let opened = open(&pool.finish_with(|disk| Some(stores[disk].clone())));
    assert_eq!(opened.volume().name, "Pöol/name 6");
    check_content(&opened.assemble(0, &[]), &data);
    // An old copy alone can be wrong. Two of three copies are enough.
    assert_eq!(
        volumes(&opened.without(&[0])).expect("two copies")[0]
            .volume
            .name,
        "Pöol/name 6"
    );
    assert!(matches!(
        volumes(&opened.without(&[1, 2])),
        Err(SpacesError::TooFewCopies {
            structure: Structure::PoolDatabase,
            found: 1,
            total: 3
        })
    ));

    // The newest copy is damaged, and the old one must not replace it.
    let disks = pool.finish_with(|disk| Some(stores[disk].clone()));
    let damaged = |indexes: &[usize]| {
        let disks: Vec<_> = (0..)
            .zip(&disks)
            .map(|(index, disk)| {
                let mut disk = Sparse::clone(disk);
                if indexes.contains(&index) {
                    disk.write(DATABASE + 9 * 64, b"XXXX");
                }
                Arc::new(disk)
            })
            .collect();
        open(&disks)
    };
    let opened = damaged(&[1]);
    assert!(opened.members[1].database_error().is_some());
    assert_eq!(opened.members[1].sequence(), Some(6));
    assert_eq!(opened.volume().name, "Pöol/name 6");
    assert!(matches!(
        damaged(&[1, 2]).volumes(),
        Err(SpacesError::NoCurrentDatabase(Structure::PoolDatabase))
    ));

    let other = Store {
        sequences: [6, 6],
        ..old
    };
    let stores = [new.clone(), other, new];
    let opened = open(&pool.finish_with(|disk| Some(stores[disk].clone())));
    assert!(matches!(
        opened.volumes(),
        Err(SpacesError::DatabasesDiffer)
    ));
}

#[test]
fn a_disk_can_have_no_copy_of_the_database() {
    let (mut pool, _, data) = pool(6);
    for disk in &mut pool.disks[4..] {
        disk.has_database = false;
    }
    let store = pool.store();
    let opened = open(&pool.finish_with(|disk| (disk < 4).then(|| store.clone())));
    assert_eq!(opened.members[5].pool_name(), None);
    assert_eq!(opened.members[5].sequence(), None);
    check_content(&opened.assemble(0, &[]), &data);
    check_content(&opened.assemble(0, &[3, 5]), &data);
    assert!(matches!(
        volumes(&opened.without(&[2, 3])),
        Err(SpacesError::TooFewCopies {
            found: 2,
            total: 4,
            ..
        })
    ));
}

#[test]
fn a_commit_decides_which_records_count() {
    let (mut pool, id, _) = pool(2);
    let old = renamed(&mut pool, id, 1);
    let new = renamed(&mut pool, id, 2);
    let is_changed = |record: &&Record| record.kind == 3 && record.fields[0..2] == [1, byte(id)];
    let mut records = old.records.clone();
    for record in &mut records {
        if is_changed(&&*record) {
            record.flags = 1;
        }
    }
    records.extend(new.records.iter().filter(is_changed).map(|record| Record {
        flags: 2,
        ..record.clone()
    }));
    for (status, name, sequence) in [
        (1, "name 1", 1),
        (2, "name 1", 1),
        (3, "name 2", 2),
        (4, "name 1", 1),
    ] {
        let store = Store {
            status,
            sequences: [1, 2],
            records: records.clone(),
            ..old.clone()
        };
        let opened = open(&pool.finish_with(|_| Some(store.clone())));
        assert_eq!(opened.volume().name, format!("Pöol/{name}"), "{status}");
        assert_eq!(opened.members[0].sequence(), Some(sequence));
    }
    for status in [0, 5] {
        let store = Store {
            status,
            ..old.clone()
        };
        let opened = open(&pool.finish_with(|_| Some(store.clone())));
        assert!(matches!(
            opened.volumes(),
            Err(SpacesError::NoCurrentDatabase(Structure::PoolDatabase))
        ));
    }
}

#[test]
fn disks_of_another_pool_and_copies_of_a_disk_are_refused() {
    let first = open(&pool(2).0.finish());
    let (mut other, _, _) = pool(2);
    other.pool = [7; 16];
    let other = open(&other.finish());
    let mixed: Vec<Disk<'_>> = first
        .without(&[1])
        .into_iter()
        .chain(other.without(&[0]))
        .collect();
    assert!(matches!(volumes(&mixed), Err(SpacesError::MixedPools)));
    // The record of the pool has another GUID than the headers.
    assert!(matches!(
        other.volumes(),
        Err(SpacesError::Malformed { .. })
    ));
    let twice: Vec<Disk<'_>> = first
        .without(&[])
        .into_iter()
        .chain(first.without(&[1]))
        .collect();
    assert!(matches!(volumes(&twice), Err(SpacesError::DuplicateDisk)));
    assert_eq!(volumes(&[]).expect("no pool"), []);
}

#[test]
fn a_disk_that_left_the_pool_changes_nothing() {
    let (mut pool, _, data) = pool(3);
    let mut store = pool.store();
    let unused = (0..3)
        .find(|index| {
            let id = pool.disks[*index].id;
            pool.extents
                .iter()
                .filter(|extent| extent.disk == id)
                .count()
                == 1
        })
        .expect("a disk without data");
    let id = pool.disks[unused].id;
    let position = store
        .records
        .iter()
        .position(|record| record.kind == 2 && record.fields[1] == byte(id));
    store.records.remove(position.expect("a disk record"));
    // Only the copy of the states on this disk goes too.
    let extent = pool.extents.iter().find(|extent| extent.disk == id);
    let extent = extent.expect("an extent").record().fields;
    store.records.retain(|record| record.fields != extent);
    let opened = open(&pool.finish_with(|_| Some(store.clone())));
    check_content(&opened.assemble(0, &[]), &data);
}

#[test]
fn a_virtual_disk_needs_its_states() {
    let (mut pool, id, _) = pool(3);
    let slot = pool.find(id).state_slot;
    let states = pool.spaces[0].id;
    let place = u64::from(slot) * 4 * MIB;
    let places = pool.places(states, false, 0, 0);
    let disks = pool.finish();
    let changed = |count: usize, offset: u64, bytes: &[u8]| {
        let disks = disks.iter().enumerate().map(|(index, disk)| {
            let mut disk = Sparse::clone(disk);
            if let Some((_, start)) = places[..count].iter().find(|(disk, _)| *disk == index) {
                disk.write(start + place + offset, bytes);
            }
            Arc::new(disk)
        });
        open(&disks.collect::<Vec<_>>())
    };
    assert_eq!(changed(1, 0, &[0; 512]).volume().map.length(), 2 * MIB);
    assert!(matches!(
        changed(3, 0, &[0; 512]).refused(),
        SpacesError::Missing(Structure::StateDatabase)
    ));
    assert!(matches!(
        changed(2, 0, &[0; 512]).refused(),
        SpacesError::TooFewCopies {
            structure: Structure::StateDatabase,
            found: 1,
            total: 3
        }
    ));
    assert!(matches!(
        changed(3, 576, b"XXXX").refused(),
        SpacesError::NoCurrentDatabase(Structure::StateDatabase)
    ));
}

/// The disk 0 was away while Windows wrote, so its copy of the states is old.
#[test]
fn the_newest_states_count() {
    let (mut pool, id, data) = pool(2);
    let (stale, place) = pool.places(id, false, 0, 0)[0];
    pool.media[stale].write(place, &content(9, 2 * MIB));
    let states = pool.spaces[0].id;
    let slot = u64::from(pool.find(id).state_slot) * 4 * MIB;
    let column = Column {
        offset: 0,
        number: 0,
        copy: 0,
        state: 5,
    };
    let guids: Vec<_> = pool.disks.iter().map(|disk| disk.guid).collect();
    let newer = Store {
        owner: pool.find(id).guid,
        blocks: 1024,
        status: 1,
        sequences: [4, 4],
        records: vec![crate::support::record::holders(&guids), column.record()],
    };
    let (good, place) = pool.places(states, false, 0, 0)[1 - stale];
    let mut disks = pool.finish();
    let mut disk = Sparse::clone(&disks[good]);
    disk.write(place + slot, &newer.bytes());
    disks[good] = Arc::new(disk);
    let opened = open(&disks);
    check_content(&opened.assemble(0, &[]), &data);
}

#[test]
fn a_data_area_can_have_its_own_place() {
    let mut pool = Builder::new(1);
    let id = pool.add(simple(1, 64 * KIB), 2 * MIB);
    let data = content(1, 2 * MIB);
    pool.write(id, 0, &data);
    pool.disks[0].data_offset = crate::support::pool::DATA;
    check_content(&open(&pool.store_disks()).assemble(0, &[]), &data);
    for offset in [0, crate::support::pool::DATA + 1] {
        pool.disks[0].data_offset = offset;
        assert!(matches!(
            open(&pool.store_disks()).volumes(),
            Err(SpacesError::Malformed {
                structure: Structure::Disk,
                ..
            })
        ));
    }
}
