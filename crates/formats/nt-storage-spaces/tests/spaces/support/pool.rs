//! Builds the disks of a pool.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::disk::Sparse;
use super::log;
use super::record::{
    Column, DiskRecord, Extent, Geometry, MIRROR, NONE, PARITY, Record, SIMPLE, Space, Store, Tier,
    holders, pool_record, seal,
};
use super::size;

pub const MIB: u64 = 1 << 20;
pub const KIB: u32 = 1 << 10;

/// The start of the partition, and its database.
pub const PARTITION: u64 = MIB;
pub const DATABASE: u64 = PARTITION + 0x1000;
const DATABASE_BLOCKS: u32 = 0x4000;
/// The start of the data area: after the database and 4 KiB.
pub const DATA: u64 = DATABASE + DATABASE_BLOCKS as u64 * 64 + 0x1000;

/// The distance between two state databases.
const STATE_SLOT: u64 = 4 * MIB;
/// The size of the disk for the state databases.
const STATES_LENGTH: u64 = 64 * MIB;

pub const DATA_USAGE: u8 = 2;
pub const VALID_DATA_USAGE: u8 = 10;
pub const CACHE_USAGE: u8 = 11;

pub const fn simple(columns: u32, chunk: u32) -> Geometry {
    Geometry {
        resiliency: SIMPLE,
        thin: false,
        columns,
        copies: 1,
        tolerance: 0,
        groups: 1,
        chunk,
        allocation: 2 * MIB,
        fault_domain: 1,
        nested_fault_domain: 0,
    }
}

pub const fn mirror(copies: u32, columns: u32, chunk: u32) -> Geometry {
    Geometry {
        resiliency: MIRROR,
        copies,
        tolerance: copies - 1,
        ..simple(columns, chunk)
    }
}

pub const fn parity(columns: u32, chunk: u32) -> Geometry {
    Geometry {
        resiliency: PARITY,
        tolerance: 1,
        ..simple(columns, chunk)
    }
}

pub const fn guid(kind: u8, id: u32) -> [u8; 16] {
    let [a, b, c, d] = id.to_be_bytes();
    [
        kind, 0x10, 0x20, 0x30, 0x41, 0x52, 0x63, 0x74, 0x85, 0x96, 0xA7, 0xB8, a, b, c, d,
    ]
}

/// Bytes that are different at each position.
pub fn content(seed: u8, length: u64) -> Vec<u8> {
    let words = (0..length / 8).flat_map(|index| {
        let word = index << 8 | u64::from(seed);
        word.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes()
    });
    words.collect()
}

pub struct Builder {
    pub slab: u64,
    pub pool: [u8; 16],
    pub pool_record: Record,
    pub disks: Vec<DiskRecord>,
    pub spaces: Vec<Space>,
    pub tiers: Vec<Tier>,
    pub extents: Vec<Extent>,
    /// The states of columns, by the id of the virtual disk.
    pub states: BTreeMap<u32, Vec<Column>>,
    pub media: Vec<Sparse>,
    /// The first free slab of each disk.
    next: Vec<u64>,
    next_id: u32,
    next_slot: u32,
}

impl Builder {
    pub fn new(disks: u32) -> Self {
        Self::with_sectors(disks, 512)
    }

    pub fn with_sectors(disks: u32, sector_size: u32) -> Self {
        const SLABS: u64 = 1024;
        let pool = guid(0xF0, 1);
        let mut builder = Self {
            slab: MIB,
            pool,
            pool_record: pool_record(pool, sector_size, MIB),
            disks: (1..=disks)
                .map(|id| DiskRecord {
                    id,
                    guid: guid(0xD0, id),
                    has_database: true,
                    data_length: SLABS * MIB,
                    data_offset: u64::MAX,
                })
                .collect(),
            spaces: Vec::new(),
            tiers: Vec::new(),
            extents: Vec::new(),
            states: BTreeMap::new(),
            media: (0..disks)
                .map(|_| Sparse::new(DATA + SLABS * MIB + MIB, 512))
                .collect(),
            next: vec![0; size(disks)],
            next_id: disks + 1,
            next_slot: 0,
        };
        let geometry = Geometry {
            allocation: STATES_LENGTH,
            ..if disks == 1 {
                simple(1, 16384 * KIB)
            } else {
                mirror(disks, 1, 16384 * KIB)
            }
        };
        let id = builder.space(1, geometry, STATES_LENGTH, 0);
        builder.find(id).state_slot = NONE;
        builder.next_slot = 0;
        builder.allocate(id, false, 0, STATES_LENGTH);
        builder
    }

    fn new_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id - 1
    }

    pub fn find(&mut self, id: u32) -> &mut Space {
        let mut spaces = self.spaces.iter_mut();
        spaces.find(|space| space.id == id).expect("a virtual disk")
    }

    fn get(&self, id: u32) -> &Space {
        let mut spaces = self.spaces.iter();
        spaces.find(|space| space.id == id).expect("a virtual disk")
    }

    fn space(&mut self, usage: u8, geometry: Geometry, length: u64, parent: u32) -> u32 {
        let id = self.new_id();
        self.next_slot += 1;
        self.spaces.push(Space {
            id,
            guid: guid(0x50, id),
            name: format!("Disk {id}"),
            usage,
            length,
            state_slot: self.next_slot - 1,
            geometry,
            write_cache: 0,
            read_cache: 0,
            parent,
            source: 0,
        });
        id
    }

    /// Adds a virtual disk. A thin one has no extents yet.
    pub fn add(&mut self, geometry: Geometry, length: u64) -> u32 {
        let is_thin = geometry.thin;
        let id = self.space(DATA_USAGE, geometry, length, 0);
        if !is_thin {
            self.allocate(id, false, 0, length);
        }
        id
    }

    /// Adds a hidden disk, which has a tier for all of its bytes.
    pub fn add_hidden(&mut self, parent: u32, usage: u8, geometry: Geometry, length: u64) -> u32 {
        let id = self.space(usage, geometry.clone(), length, parent);
        self.add_tier(id, geometry, 0, length);
        id
    }

    pub fn add_tier(&mut self, space: u32, geometry: Geometry, start: u64, length: u64) -> u32 {
        let id = self.new_id();
        self.tiers.push(Tier {
            id,
            space,
            geometry,
            ranges: vec![(start, length)],
        });
        self.allocate(id, true, start, length);
        id
    }

    /// The geometry of a virtual disk or a tier, and its start.
    fn geometry(&self, is_tier: bool, id: u32) -> (Geometry, u64) {
        if is_tier {
            let mut tiers = self.tiers.iter();
            let tier = tiers.find(|tier| tier.id == id).expect("a tier");
            (tier.geometry.clone(), tier.ranges[0].0)
        } else {
            (self.get(id).geometry.clone(), 0)
        }
    }

    /// Gives extents to a range. Each column and copy is on another disk, and the
    /// first disk is not the same for each row. The extents have old bytes.
    pub fn allocate(&mut self, owner: u32, is_tier: bool, start: u64, length: u64) {
        let (geometry, _) = self.geometry(is_tier, owner);
        let row = geometry.allocation * u64::from(geometry.data_columns());
        let slabs = geometry.allocation / self.slab;
        for (turn, offset) in (start..start + length).step_by(size(row)).enumerate() {
            for column in 0..geometry.columns {
                for copy in 0..geometry.copies {
                    let index = column * geometry.copies + copy;
                    let disk = (turn + size(owner) + size(index)) % self.disks.len();
                    let place = self.next[disk];
                    self.next[disk] += slabs;
                    self.extents.push(Extent {
                        flags: if is_tier { Extent::OF_TIER } else { 0 },
                        length: slabs,
                        owner,
                        offset: offset / self.slab,
                        column,
                        copy,
                        replacement: NONE,
                        disk: self.disks[disk].id,
                        place,
                    });
                    if geometry.allocation <= 8 * MIB {
                        let old = vec![0xEE; size(geometry.allocation)];
                        self.media[disk].write(DATA + place * self.slab, &old);
                    }
                }
            }
        }
    }

    /// The offsets on the disks of the copies of one column.
    pub fn places(&self, owner: u32, is_tier: bool, row: u64, column: u32) -> Vec<(usize, u64)> {
        let extents = self.extents.iter().filter(|extent| {
            (extent.owner, extent.flags & Extent::OF_TIER != 0) == (owner, is_tier)
                && extent.offset * self.slab == row
                && extent.column == column
        });
        extents
            .map(|extent| {
                let mut disks = self.disks.iter();
                let disk = disks.position(|disk| disk.id == extent.disk);
                (disk.expect("a disk"), DATA + extent.place * self.slab)
            })
            .collect()
    }

    /// Writes to the extents of a virtual disk, and makes the parity of the stripes.
    pub fn write(&mut self, space: u32, offset: u64, bytes: &[u8]) {
        let mut done = 0;
        while done < bytes.len() {
            let position = offset + done as u64;
            let (owner, is_tier) = self.owner(space, position);
            let (geometry, start) = self.geometry(is_tier, owner);
            let data_columns = u64::from(geometry.data_columns());
            let columns = u64::from(geometry.columns);
            let chunk = u64::from(geometry.chunk);
            let row_length = geometry.allocation * data_columns;
            let row = start + (position - start) / row_length * row_length;
            let (unit, within) = ((position - row) / chunk, (position - row) % chunk);
            let (stripe, logical) = (unit / data_columns, unit % data_columns);
            // The parity moves to the left, so the data turns by `data_columns`.
            let physical = |logical: u64| {
                let turn = if geometry.resiliency == PARITY {
                    stripe * data_columns
                } else {
                    0
                };
                u32::try_from((logical + turn) % columns).expect("a column")
            };
            let count = (bytes.len() - done).min(size(chunk - within));
            for (disk, place) in self.places(owner, is_tier, row, physical(logical)) {
                let place = place + stripe * chunk + within;
                self.media[disk].write(place, &bytes[done..][..count]);
            }
            if geometry.resiliency == PARITY {
                let mut sum = vec![0; size(chunk)];
                for logical in 0..data_columns {
                    let (disk, place) = self.places(owner, is_tier, row, physical(logical))[0];
                    let data = self.media[disk].read(place + stripe * chunk, size(chunk));
                    sum.iter_mut()
                        .zip(data)
                        .for_each(|(sum, byte)| *sum ^= byte);
                }
                let (disk, place) = self.places(owner, is_tier, row, physical(data_columns))[0];
                self.media[disk].write(place + stripe * chunk, &sum);
            }
            done += count;
        }
    }

    fn owner(&self, space: u32, offset: u64) -> (u32, bool) {
        let mut tiers = self.tiers.iter().filter(|tier| tier.space == space);
        let tier = tiers.find(|tier| {
            let (start, length) = tier.ranges[0];
            (start..start + length).contains(&offset)
        });
        tier.map_or((space, false), |tier| (tier.id, true))
    }

    /// Adds the table of the valid data of a virtual disk with parity. Each change is
    /// one slot of its log.
    pub fn add_valid_data(
        &mut self,
        space: u32,
        (group, stripe): (u64, u32),
        changes: &[Vec<u8>],
    ) -> u32 {
        let hidden = self.add_hidden(space, VALID_DATA_USAGE, mirror(2, 1, 64 * KIB), 2 * MIB);
        let owner = self.get(space).guid;
        let groups = u32::try_from(self.get(space).length / group).expect("few groups");
        let header = log::header(log::VALID_DATA, owner, (group, stripe, groups));
        self.write(hidden, 0, &header);
        for (number, change) in (0..).zip(changes) {
            let slot = log::slot(owner, number + 1, std::slice::from_ref(change));
            self.write_slot(hidden, number, &slot);
        }
        hidden
    }

    /// Adds a cache with 16 lines. Its first slot is a marker.
    pub fn add_cache(&mut self, space: u32, geometry: Geometry, line: u32) -> u32 {
        const COUNT: u32 = 16;
        let hidden = self.add_hidden(space, CACHE_USAGE, geometry, 8 * MIB);
        self.find(space).write_cache = 8 * MIB;
        let owner = self.get(space).guid;
        let header = log::header(log::CACHE, owner, (log::LINES, line, COUNT));
        self.write(hidden, 0, &header);
        self.write_slot(hidden, 0, &log::marker(owner, 1));
        hidden
    }

    pub fn write_slot(&mut self, hidden: u32, number: u64, slot: &[u8]) {
        self.write(hidden, log::SLOTS + number * log::SLOT as u64, slot);
    }

    /// The database of the pool.
    pub fn store(&self) -> Store {
        let mut records = vec![self.pool_record.clone()];
        records.extend(self.disks.iter().map(DiskRecord::record));
        records.extend(self.spaces.iter().map(Space::record));
        records.extend(self.extents.iter().map(Extent::record));
        records.extend(self.tiers.iter().map(Tier::record));
        Store {
            owner: self.pool,
            blocks: DATABASE_BLOCKS,
            status: 1,
            sequences: [9, 9],
            records,
        }
    }

    pub fn extents_of(&mut self, owner: u32) -> Vec<&mut Extent> {
        let extents = self.extents.iter_mut();
        extents.filter(|extent| extent.owner == owner).collect()
    }

    /// Adds a tier without a virtual disk.
    pub fn add_template(&mut self) {
        let id = self.new_id();
        self.tiers.push(Tier {
            id,
            space: 0,
            geometry: Geometry {
                allocation: u64::MAX,
                columns: NONE,
                ..mirror(2, 1, 256 * KIB)
            },
            ranges: Vec::new(),
        });
    }

    pub fn finish(mut self) -> Vec<Arc<Sparse>> {
        self.store_disks()
    }

    /// Writes the metadata to copies of the disks.
    pub fn store_disks(&mut self) -> Vec<Arc<Sparse>> {
        let store = self.store();
        self.finish_with(|_| Some(store.clone()))
    }

    /// Writes the metadata. `store` returns the database of each disk.
    pub fn finish_with(&mut self, store: impl Fn(usize) -> Option<Store>) -> Vec<Arc<Sparse>> {
        let guids: Vec<_> = self.disks.iter().map(|disk| disk.guid).collect();
        let states = self.spaces[0].id;
        let owners = self.spaces.iter().filter(|space| space.state_slot != NONE);
        let databases: Vec<_> = owners
            .map(|space| {
                let mut records = vec![holders(&guids)];
                let columns = self.states.get(&space.id).into_iter().flatten();
                records.extend(columns.map(Column::record));
                let store = Store {
                    owner: space.guid,
                    blocks: 1024,
                    status: 1,
                    sequences: [3, 3],
                    records,
                };
                (u64::from(space.state_slot) * STATE_SLOT, store.bytes())
            })
            .collect();
        for (offset, bytes) in databases {
            self.write(states, offset, &bytes);
        }
        let disks = self.media.iter().cloned().zip(&self.disks).enumerate();
        disks
            .map(|(index, (mut media, disk))| {
                media.write_gpt(PARTITION, media.length() - 2 * MIB);
                let mut header = [0; 512];
                header[..12].copy_from_slice(b"SPACEDB \0\x03\x02\0");
                header[0x20..0x30].copy_from_slice(&self.pool);
                header[0x30..0x40].copy_from_slice(&disk.guid);
                let store = store(index);
                header[0x41] = u8::from(store.is_some());
                seal(&mut header);
                media.write(PARTITION, &header);
                if let Some(store) = store {
                    media.write(DATABASE, &store.bytes());
                }
                Arc::new(media)
            })
            .collect()
    }
}
