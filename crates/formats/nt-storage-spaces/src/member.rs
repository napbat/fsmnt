//! One physical disk of a pool.

use alloc::boxed::Box;

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{try_box, try_box_with};

use crate::disk_header::DiskHeader;
use crate::error::{Result, SpacesError, Structure, of_copy};
use crate::field::{BLOCK, Block};
use crate::locate::{Partition, pool_partition};
use crate::record::{Database, Resiliency, usage};
use crate::store::{ReadStore, Records, StoreHeader};

/// The offset of the pool database in the partition.
pub(crate) const DATABASE: u64 = 0x1000;

/// A physical disk of a storage pool, with the copy of the pool database on it.
#[derive(Debug)]
pub struct Member {
    pub(crate) partition: Partition,
    pub(crate) header: DiskHeader,
    pub(crate) copy: Option<Copy>,
}

/// A copy of the pool database.
#[derive(Debug)]
pub(crate) struct Copy {
    /// The header, if it is good.
    pub(crate) header: Option<StoreHeader>,
    pub(crate) database: Result<Box<Database>>,
}

/// A physical disk in the database of a pool. It can be missing.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DiskInfo<'a> {
    /// The name that a user gave to the disk. It can be empty.
    pub name: &'a str,
    /// The GUID, in the order of its text.
    pub guid: [u8; 16],
    /// Whether the disk has a copy of the pool database.
    pub has_database: bool,
}

/// A virtual disk in the database of a pool.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SpaceInfo<'a> {
    /// The name.
    pub name: &'a str,
    /// The GUID, in the order of its text.
    pub guid: [u8; 16],
    /// The length in bytes.
    pub length: u64,
    /// How the data is on the columns. A virtual disk with tiers can have parts with
    /// another value.
    pub resiliency: Resiliency,
    /// The number of columns, with the ones for the parity.
    pub columns: u32,
    /// The number of copies of each column.
    pub copies: u32,
    /// Whether Windows allocates space only when something writes.
    pub is_thin: bool,
}

impl Member {
    /// Reads the metadata of a physical disk.
    ///
    /// `source` is the whole disk and `length` is its length in bytes. Returns `None`
    /// if the disk has no partition of a storage pool.
    ///
    /// A damaged copy of the pool database is not an error, because the other disks of
    /// the pool have a copy too. [`database_error`](Self::database_error) returns it.
    ///
    /// # Errors
    ///
    /// Returns an error if a read of the partition table or of the header fails, if
    /// the header is damaged or has an unknown version, or if there is no memory.
    pub fn read(source: &dyn ReadAt, length: u64, sector_size: u32) -> Result<Option<Self>> {
        if !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
            return Err(SpacesError::SectorSize(sector_size));
        }
        let mut block = try_box_with(|| [0; BLOCK])?;
        let partition = pool_partition(source, length, u64::from(sector_size), &mut block)?;
        let Some(partition) = partition else {
            return Ok(None);
        };
        if partition.length < BLOCK as u64 {
            return Err(SpacesError::Missing(Structure::DiskHeader));
        }
        let header = Self::read_header(source, partition, &mut block)?;
        drop(block);
        let copy = if header.has_database {
            Some(Copy::read(source, partition, &header)?)
        } else {
            None
        };
        Ok(Some(Self {
            partition,
            header,
            copy,
        }))
    }

    fn read_header(
        source: &dyn ReadAt,
        partition: Partition,
        block: &mut Block,
    ) -> Result<DiskHeader> {
        source.read_exact_at(partition.start, block)?;
        DiskHeader::parse(block)
    }

    fn database(&self) -> Option<&Database> {
        let copy = self.copy.as_ref()?;
        copy.database.as_deref().ok()
    }

    /// Returns the GUID of the pool, in the order of its text. Disks with the same
    /// value belong together.
    #[must_use]
    pub const fn pool(&self) -> [u8; 16] {
        self.header.pool
    }

    /// Returns the GUID of the physical disk, in the order of its text.
    #[must_use]
    pub const fn disk_guid(&self) -> [u8; 16] {
        self.header.disk
    }

    /// Returns the name of the pool, or `None` if the disk has no good copy of the
    /// database. A large pool has copies on some of its disks only.
    #[must_use]
    pub fn pool_name(&self) -> Option<&str> {
        self.database().map(|database| database.pool.name.as_str())
    }

    /// Returns the sequence of the copy of the database, or `None` if the disk has
    /// no copy with a good header. In a pool, the highest one is the newest.
    #[must_use]
    pub fn sequence(&self) -> Option<u64> {
        let copy = self.copy.as_ref()?;
        copy.header.map(|header| header.sequence)
    }

    /// Returns why the copy of the database on the disk is not usable.
    #[must_use]
    pub fn database_error(&self) -> Option<&SpacesError> {
        self.copy.as_ref()?.database.as_ref().err()
    }

    /// Returns the disks in the copy of the database, also the ones that are missing.
    pub fn disks(&self) -> impl Iterator<Item = DiskInfo<'_>> {
        let disks = self.database().map(|database| &database.disks);
        disks.into_iter().flatten().map(|disk| DiskInfo {
            name: &disk.name,
            guid: disk.guid,
            has_database: disk.has_database,
        })
    }

    /// Returns the virtual disks in the copy of the database.
    pub fn spaces(&self) -> impl Iterator<Item = SpaceInfo<'_>> {
        let spaces = self.database().map(|database| &database.spaces);
        spaces
            .into_iter()
            .flatten()
            .filter(|space| space.usage == usage::DATA)
            .map(|space| SpaceInfo {
                name: &space.name,
                guid: space.guid,
                length: space.length,
                resiliency: space.geometry.resiliency,
                columns: space.geometry.columns,
                copies: space.geometry.copies,
                is_thin: space.geometry.is_thin,
            })
    }
}

impl Copy {
    fn read(source: &dyn ReadAt, partition: Partition, disk: &DiskHeader) -> Result<Self> {
        const STRUCTURE: Structure = Structure::PoolDatabase;
        let read: ReadStore<'_> = &|offset, buffer| {
            // `room` and the minimum length of the partition limit the offset.
            source.read_exact_at(partition.start + DATABASE + offset, buffer)?;
            Ok(())
        };
        let room = partition.length.checked_sub(DATABASE);
        let Some(room) = room.filter(|&room| room >= BLOCK as u64) else {
            return Ok(Self {
                header: None,
                database: Err(SpacesError::Missing(STRUCTURE)),
            });
        };
        let header = match of_copy(StoreHeader::read(read, disk.pool, STRUCTURE))? {
            Ok(header) => header,
            Err(error) => {
                return Ok(Self {
                    header: None,
                    database: Err(error),
                });
            }
        };
        let database = Records::read(read, &header, disk.pool, room, STRUCTURE)
            .and_then(|records| Database::decode(&records))
            .and_then(|database| Ok(try_box(database)?));
        Ok(Self {
            header: Some(header),
            database: of_copy(database)?,
        })
    }
}
