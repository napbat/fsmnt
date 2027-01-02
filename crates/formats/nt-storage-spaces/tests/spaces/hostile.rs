//! Metadata with random damage. Each result is a map or an error, and never a panic,
//! a loop without an end or a huge allocation.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fsmnt_testkit::Random;
use nt_storage_spaces::{Member, unsupported_volumes, volumes};

use crate::support::disk::Sparse;
use crate::support::log::{self, lengths, line, slot, stripes};
use crate::support::pool::{
    Builder, CACHE_USAGE, KIB, MIB, VALID_DATA_USAGE, mirror, parity, simple,
};
use crate::support::read_member;
use crate::support::record::{Geometry, Store};

/// A time that a loop over a hostile number does not meet.
const LIMIT: Duration = Duration::from_secs(20);

/// A pool with each kind of metadata. Returns the hidden disks too.
fn pool() -> (Builder, u32, u32) {
    let mut pool = Builder::new(4);
    let stripe = 128 * KIB;
    let id = pool.add(parity(3, 64 * KIB), 8 * MIB);
    let changes = [
        stripes(0, 2, &lengths(&[[true; 16], [false; 16]].concat())),
        stripes(4 * MIB, 1, &[0xF0, 1, 0, 0x80]),
    ];
    let table = pool.add_valid_data(id, (4 * MIB, stripe), &changes);
    let cache = pool.add_cache(id, mirror(2, 2, 32 * KIB), stripe);
    let owner = pool.find(id).guid;
    let some: Vec<bool> = (0..256).map(|sector| sector % 50 < 20).collect();
    let changes = [
        line(u64::from(stripe), 0, 2, &lengths(&some)),
        line(4 * u64::from(stripe), 1, 3, &[]),
    ];
    pool.write_slot(cache, 1, &slot(owner, 2, &changes));
    pool.add(mirror(2, 2, 64 * KIB), 4 * MIB);
    let thin = Geometry {
        thin: true,
        ..simple(2, 64 * KIB)
    };
    let thin = pool.add(thin, 1 << 40);
    pool.allocate(thin, false, 8 * MIB, 4 * MIB);
    (pool, table, cache)
}

/// Reads a pool, and returns whether all of it was good.
fn read(disks: &[Arc<Sparse>]) -> bool {
    let start = Instant::now();
    let members: Vec<Option<Member>> = disks
        .iter()
        .map(|disk| read_member(disk).ok().flatten())
        .collect();
    let disks: Vec<_> = members
        .iter()
        .zip(disks)
        .filter_map(|(member, disk)| {
            Some(nt_storage_spaces::Disk {
                member: member.as_ref()?,
                reader: &**disk,
            })
        })
        .collect();
    let found = volumes(&disks).map_or(0, |volumes| volumes.len());
    let refused = unsupported_volumes(&disks).map_or(1, |volumes| volumes.len());
    assert!(start.elapsed() < LIMIT);
    found == 3 && refused == 0
}

/// Changes one to three bytes. Small and large values are more probable.
fn damage(random: &mut Random, bytes: &mut [u8]) {
    for _ in 0..=random.below(3) {
        let position = random.below(bytes.len());
        bytes[position] = match random.below(4) {
            0 => 0,
            1 => 0xFF,
            2 => bytes[position] ^ 1 << random.below(8),
            _ => random.next().to_le_bytes()[0],
        };
    }
}

#[test]
fn damaged_records_give_an_error_or_a_map() {
    let (mut pool, _, _) = pool();
    assert!(read(&pool.store_disks()));
    let store = pool.store();
    let mut random = Random::new(1);
    let disks = pool.store_disks();
    let mut good = 0;
    for _ in 0..1500 {
        let mut store = store.clone();
        let index = random.below(store.records.len());
        damage(&mut random, &mut store.records[index].fields);
        let bytes = store.bytes();
        let disks: Vec<_> = disks
            .iter()
            .map(|disk| {
                let mut disk = Sparse::clone(disk);
                disk.write(crate::support::pool::DATABASE, &bytes);
                Arc::new(disk)
            })
            .collect();
        good += usize::from(read(&disks));
    }
    assert!(good < 1500, "{good}");
}

/// The header and the blocks have random damage, but the checksum is right.
#[test]
fn damaged_databases_give_an_error_or_a_map() {
    let (mut pool, _, _) = pool();
    let store: Store = pool.store();
    let bytes = store.bytes();
    let disks = pool.store_disks();
    let mut random = Random::new(2);
    for round in 0..1000 {
        let mut bytes = bytes.clone();
        if round % 2 == 0 {
            damage(&mut random, &mut bytes[0x10..0x50]);
            crate::support::record::seal(&mut bytes[..512]);
        } else {
            let block = 8 + random.below(bytes.len() / 64 - 8);
            damage(&mut random, &mut bytes[block * 64..][..32]);
        }
        let disks: Vec<_> = disks
            .iter()
            .map(|disk| {
                let mut disk = Sparse::clone(disk);
                disk.write(crate::support::pool::DATABASE, &bytes);
                Arc::new(disk)
            })
            .collect();
        read(&disks);
    }
}

#[test]
fn damaged_logs_give_an_error_or_a_map() {
    let (mut pool, table, cache) = pool();
    let parent = pool.find(cache).parent;
    assert_eq!(pool.find(cache).usage, CACHE_USAGE);
    assert_eq!(pool.find(table).usage, VALID_DATA_USAGE);
    let owner = pool.find(parent).guid;
    let mut random = Random::new(3);
    for round in 0..1000 {
        let (hidden, signature, values) = if round % 2 == 0 {
            (table, log::VALID_DATA, (4 * MIB, 128 * KIB, 2))
        } else {
            (cache, log::CACHE, (log::LINES, 128 * KIB, 16))
        };
        let header = log::header(signature, owner, values);
        let changes = if round % 2 == 0 {
            vec![stripes(0, 1, &[0xF0, 1, 0, 0x80])]
        } else {
            vec![line(0, 0, 1, &[0x5A; 32]), line(4 * 128 * 1024, 1, 3, &[])]
        };
        let old = pool.media.clone();
        match random.below(3) {
            0 => {
                let mut header = header;
                damage(&mut random, &mut header[0x28..]);
                log::seal(&mut header, 0x60);
                pool.write(hidden, 0, &header);
            }
            1 => {
                let mut slot = slot(owner, 9, &changes);
                damage(&mut random, &mut slot[0x20..0x80]);
                log::seal(&mut slot, log::SLOT);
                pool.write_slot(hidden, 2, &slot);
            }
            _ => {
                let mut checkpoint = log::checkpoint(owner, 1, 1, &changes);
                damage(&mut random, &mut checkpoint[0x28..0x50]);
                log::seal(&mut checkpoint, 0x50);
                pool.write(hidden, log::CHECKPOINTS, &checkpoint);
            }
        }
        read(&pool.store_disks());
        pool.media = old;
    }
}
