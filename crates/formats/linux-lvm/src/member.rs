//! One physical volume.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_collect, try_push};

use crate::area;
use crate::disk::Disk;
use crate::error::{LvmError, Result};
use crate::group::{self, Kind, PhysicalVolume, Target, VolumeGroup};
use crate::io::ReadAt;
use crate::label::{self, DataArea, SCAN_SIZE, SECTOR};
use crate::superblock::{self, Superblock};
use crate::uuid::Uuid;

/// The value of [`Member::group`] for a member that does not know its group.
pub const NO_GROUP: [u8; 16] = [0; 16];

/// The limit of superblocks that [`Member::read`] reads. Each one is a request.
const MAX_SUPERBLOCKS: usize = 4096;

/// A disk or a partition that is a physical volume of LVM2.
#[derive(Clone, Debug)]
pub struct Member {
    uuid: Uuid,
    label_sector: u64,
    length: u64,
    device_size: u64,
    data_areas: Vec<DataArea>,
    metadata_areas: usize,
    damaged_areas: usize,
    in_use: bool,
    text: Option<VolumeGroup>,
    /// The superblocks of RAID images, in the order of their offsets.
    superblocks: Vec<(u64, Superblock)>,
}

impl Member {
    /// Reads the metadata of a disk or a partition of `length` bytes. `None` if it
    /// is not a physical volume of LVM2.
    ///
    /// # Errors
    ///
    /// Returns an error if the source fails, if there is no memory, if the label is
    /// damaged, or if no metadata area is good. One good area is enough: see
    /// [`damaged_metadata_areas`](Self::damaged_metadata_areas).
    pub fn read(
        source: &(impl ReadAt + ?Sized),
        length: u64,
        sector_size: u32,
    ) -> Result<Option<Self>> {
        let disk = Disk {
            source,
            length,
            sector_size: u64::from(sector_size.max(1)),
        };
        let scan = usize::try_from(length).map_or(SCAN_SIZE, |length| length.min(SCAN_SIZE));
        // A label alone fills one sector.
        if scan < SECTOR {
            return Ok(None);
        }
        let start = disk.read(0, scan)?;
        let Some(header) = label::find(&start)? else {
            return Ok(None);
        };

        let mut text: Option<VolumeGroup> = None;
        let mut first_error = None;
        let mut damaged_areas = 0;
        let mut previous = None;
        for &offset in &header.metadata_areas {
            match read_area(&disk, offset, &mut previous) {
                Ok(Some(found)) => {
                    if text
                        .as_ref()
                        .is_none_or(|text| text.sequence < found.sequence)
                    {
                        text = Some(found);
                    }
                }
                Ok(None) => {}
                Err(error @ LvmError::OutOfMemory(_)) => return Err(error),
                Err(error) => {
                    damaged_areas += 1;
                    first_error = first_error.or(Some(error));
                }
            }
        }
        if let Some(error) = first_error
            && damaged_areas == header.metadata_areas.len()
        {
            return Err(error);
        }
        let superblocks = match &text {
            Some(text) => read_superblocks(&disk, text, header.uuid)?,
            None => Vec::new(),
        };
        Ok(Some(Self {
            uuid: header.uuid,
            label_sector: header.sector,
            length,
            device_size: header.device_size,
            data_areas: header.data_areas,
            metadata_areas: header.metadata_areas.len(),
            damaged_areas,
            in_use: header.in_use || text.is_some(),
            text,
            superblocks,
        }))
    }

    /// Returns the group: members with the same value belong together.
    ///
    /// It is a hash of the identifier of the volume group. It is [`NO_GROUP`] if
    /// the member has no metadata text. Then the member has no group, or another
    /// member [`lists`](Self::lists) it.
    #[must_use]
    pub fn group(&self) -> [u8; 16] {
        self.text.as_ref().map_or(NO_GROUP, |text| text.uuid.hash())
    }

    /// Returns whether the metadata of this member names `other` as a physical
    /// volume of the group.
    #[must_use]
    pub fn lists(&self, other: &Self) -> bool {
        self.find(other.uuid).is_some()
    }

    /// Returns whether the member belongs to a volume group, as far as it knows. A
    /// member without text has a flag for this since LVM 2.02.
    #[must_use]
    pub const fn in_use(&self) -> bool {
        self.in_use
    }

    /// Returns the identifier of the physical volume.
    #[must_use]
    pub const fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Returns the sector of 512 bytes that holds the label.
    #[must_use]
    pub const fn label_sector(&self) -> u64 {
        self.label_sector
    }

    /// Returns the size of the device in bytes, as its header states it.
    #[must_use]
    pub const fn device_size(&self) -> u64 {
        self.device_size
    }

    /// Returns the length that the caller gave to [`read`](Self::read).
    pub(crate) const fn length(&self) -> u64 {
        self.length
    }

    /// Returns where the bytes of the volumes can be.
    #[must_use]
    pub fn data_areas(&self) -> &[DataArea] {
        &self.data_areas
    }

    /// Returns the number of metadata areas. It can be zero.
    #[must_use]
    pub const fn metadata_areas(&self) -> usize {
        self.metadata_areas
    }

    /// Returns the number of metadata areas that cannot be read.
    #[must_use]
    pub const fn damaged_metadata_areas(&self) -> usize {
        self.damaged_areas
    }

    /// Returns the volume group, if this member has the metadata text.
    #[must_use]
    pub const fn volume_group(&self) -> Option<&VolumeGroup> {
        self.text.as_ref()
    }

    /// Returns what the metadata text of this member says about the member.
    #[must_use]
    pub fn physical_volume(&self) -> Option<&PhysicalVolume> {
        self.find(self.uuid)
    }

    fn find(&self, uuid: Uuid) -> Option<&PhysicalVolume> {
        let mut volumes = self.text.as_ref()?.physical_volumes.iter();
        volumes.find(|volume| volume.uuid == uuid)
    }

    /// Returns the superblock of a RAID image at this offset.
    pub(crate) fn superblock(&self, offset: u64) -> Option<&Superblock> {
        let index = self
            .superblocks
            .binary_search_by_key(&offset, |entry| entry.0);
        index.ok().map(|index| &self.superblocks[index].1)
    }
}

/// Reads a metadata area. `None` if it has no text, or the same text as the area
/// before, which is in `previous`.
fn read_area<S: ReadAt + ?Sized>(
    disk: &Disk<'_, S>,
    offset: u64,
    previous: &mut Option<Vec<u8>>,
) -> Result<Option<VolumeGroup>> {
    let Some(text) = area::read_text(disk, offset)? else {
        return Ok(None);
    };
    if previous.as_ref() == Some(&text) {
        return Ok(None);
    }
    let group = group::parse(&text)?;
    *previous = Some(text);
    Ok(Some(group))
}

/// Reads the superblocks of the RAID images that are on this member.
///
/// A superblock that cannot be read is left out: the volumes that do not need it
/// stay readable.
fn read_superblocks<S: ReadAt + ?Sized>(
    disk: &Disk<'_, S>,
    group: &VolumeGroup,
    uuid: Uuid,
) -> Result<Vec<(u64, Superblock)>> {
    let mut volumes = group.physical_volumes.iter();
    let Some(own) = volumes.position(|volume| volume.uuid == uuid) else {
        return Ok(Vec::new());
    };
    let data_start = group.physical_volumes[own].data_start;
    let segments = group
        .logical_volumes
        .iter()
        .flat_map(|volume| &volume.segments);
    let images = segments.flat_map(|segment| match &segment.kind {
        Kind::Raid { images, .. } => images.as_slice(),
        _ => &[],
    });
    let offsets = images
        .filter_map(|image| {
            let first = group.logical_volumes[image.superblock?].segments.first()?;
            match &first.kind {
                Kind::Striped { areas, .. } => areas.first(),
                _ => None,
            }
        })
        .filter(|area| matches!(area.target, Target::Physical(index) if index == own))
        .map(|area| data_start + area.offset);
    let mut offsets = try_collect(offsets)?;
    offsets.sort_unstable();
    offsets.dedup();
    offsets.truncate(MAX_SUPERBLOCKS);
    let mut superblocks = Vec::new();
    for offset in offsets {
        let block = match disk.read(offset, superblock::SIZE) {
            Ok(block) => block,
            Err(error @ LvmError::OutOfMemory(_)) => return Err(error),
            Err(_) => continue,
        };
        if let Some(superblock) = Superblock::parse(&block) {
            try_push(&mut superblocks, (offset, superblock))?;
        }
    }
    Ok(superblocks)
}
