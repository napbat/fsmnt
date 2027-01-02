//! Disks that Windows Server 2003 R2 and 2008 R2 made, from the tests of libldm.
//!
//! `testdata/gen-fixtures.sh` gets the images. A test skips itself without them.

use fsmnt_parser_core::block_map::{ManagedVolume, Mapping, ParityLayout, Place};
use fsmnt_testkit::{Cursor, read_optional_fixture};
use nt_ldm::{DatabaseState, Member, VolumeKind, unsupported_volumes, volumes};

const TEXT: &[u8] = b"Filesystem test";

/// Disks of one group, with their metadata.
struct Disks {
    images: Vec<Vec<u8>>,
    members: Vec<Member>,
}

impl Disks {
    fn open(names: &[&str]) -> Option<Self> {
        let mut images = Vec::new();
        let mut members = Vec::new();
        for name in names {
            let Some(image) = read_optional_fixture(
                env!("CARGO_MANIFEST_DIR"),
                format!("testdata/ldm-{name}.img"),
            ) else {
                eprintln!("skipped: run testdata/gen-fixtures.sh to get the images");
                return None;
            };
            let length = image.len() as u64;
            let mut reader = Cursor::new(image);
            let member = Member::read(&mut reader, length, 512)
                .expect("valid metadata")
                .expect("a dynamic disk");
            assert_eq!(member.state(), DatabaseState::Clean);
            images.push(reader.into_inner());
            members.push(member);
        }
        Some(Self { images, members })
    }

    fn volume(&self, name: &str) -> ManagedVolume {
        assert!(
            unsupported_volumes(&self.members)
                .expect("a readable group")
                .is_empty()
        );
        volumes(&self.members)
            .expect("a readable group")
            .into_iter()
            .find(|volume| volume.name.ends_with(name))
            .expect("the volume")
    }

    fn kind(&self, name: &str) -> Option<VolumeKind> {
        self.members[0]
            .volumes()
            .find(|volume| volume.name == name)
            .and_then(|volume| volume.kind)
    }

    fn sector_at(&self, place: Option<Place>, offset: u64) -> Option<&[u8]> {
        let place = place?;
        let start = usize::try_from(place.offset + offset).expect("a small disk");
        self.images[place.member].get(start..start + 512)
    }

    /// Reads a sector. A test reader for the mappings of these volumes.
    fn sector(&self, volume: &ManagedVolume, number: u64) -> Vec<u8> {
        let offset = number * 512;
        let segment = volume.map.segment_at(offset).expect("inside the volume");
        let offset = offset - segment.start;
        let sector = match &segment.mapping {
            Mapping::Linear(place) => self.sector_at(*place, offset),
            Mapping::Mirrored(columns) => self.sector_at(
                columns.iter().copied().find(Option::is_some).flatten(),
                offset,
            ),
            Mapping::Striped { chunk, columns } => {
                let (number, count) = (offset / chunk, columns.len() as u64);
                let column = usize::try_from(number % count).expect("a few columns");
                self.sector_at(columns[column], number / count * chunk + offset % chunk)
            }
            Mapping::Parity {
                chunk,
                layout: ParityLayout::LeftSymmetric,
                first_stripe,
                columns,
            } => {
                let (number, count) = (offset / chunk, columns.len() as u64);
                let row = number / (count - 1);
                let parity = count - 1 - (first_stripe + row) % count;
                let column = (parity + 1 + number % (count - 1)) % count;
                let column = usize::try_from(column).expect("a few columns");
                let offset = row * chunk + offset % chunk;
                if columns[column].is_some() {
                    self.sector_at(columns[column], offset)
                } else {
                    let mut sum = vec![0; 512];
                    for (index, place) in columns.iter().enumerate() {
                        if index != column {
                            let other = self.sector_at(*place, offset).expect("a present column");
                            sum.iter_mut().zip(other).for_each(|(a, b)| *a ^= b);
                        }
                    }
                    return sum;
                }
            }
            other => panic!("unexpected mapping: {other:?}"),
        };
        sector.expect("a present column").to_vec()
    }

    /// Checks that the volume has an NTFS filesystem with its parts in order: the boot
    /// sector, the numbers of the MFT records, the copy of the boot sector, and the
    /// content of the test file.
    fn check_ntfs(&self, name: &str) {
        let volume = self.volume(name);
        let sectors = volume.map.length() / 512;
        let boot = self.sector(&volume, 0);
        assert_eq!(&boot[3..7], b"NTFS", "{name}");
        let field = |offset: usize| {
            u64::from_le_bytes(*boot[offset..].first_chunk().expect("inside the sector"))
        };
        assert_eq!(self.sector(&volume, field(0x28)), boot, "{name}");
        let mft = field(0x30) * u64::from(boot[13]);
        // The first 16 records are the ones of NTFS itself.
        for record in 0..16_u32 {
            let sector = self.sector(&volume, mft + u64::from(record) * 2);
            assert_eq!(&sector[..4], b"FILE", "{name}: record {record}");
            assert_eq!(sector[0x2C..0x30], record.to_le_bytes(), "{name}");
        }
        let found = (0..sectors).any(|number| {
            self.sector(&volume, number)
                .windows(TEXT.len())
                .any(|window| window == TEXT)
        });
        assert!(found, "{name}: no test file");
    }
}

#[test]
fn windows_2003_volumes() {
    for (names, volume, kind) in [
        (&["simple-1"][..], "Volume1", VolumeKind::Simple),
        (&["spanned-2", "spanned-1"], "Volume2", VolumeKind::Spanned),
        (&["striped-2", "striped-1"], "Stripe1", VolumeKind::Striped),
        (
            &["mirrored-1", "mirrored-2"],
            "Volume3",
            VolumeKind::Mirrored,
        ),
        (&["mirrored-2"], "Volume3", VolumeKind::Mirrored),
        (
            &["raid5-1", "raid5-2", "raid5-3"],
            "Raid1",
            VolumeKind::Raid5,
        ),
        (&["raid5-1", "raid5-3"], "Raid1", VolumeKind::Raid5),
    ] {
        check("2003r2", names, volume, kind);
    }
}

#[test]
fn windows_2008_volumes() {
    for (names, volume, kind) in [
        (
            &["spanned-1", "spanned-2"][..],
            "Volume1",
            VolumeKind::Spanned,
        ),
        (&["striped-1", "striped-2"], "Volume2", VolumeKind::Striped),
        (&["mirrored-1"], "Volume3", VolumeKind::Mirrored),
        (&["mirrored-2"], "Volume3", VolumeKind::Mirrored),
        (
            &["raid5-3", "raid5-2", "raid5-1"],
            "Volume4",
            VolumeKind::Raid5,
        ),
        (&["raid5-2", "raid5-3"], "Volume4", VolumeKind::Raid5),
    ] {
        check("2008r2", names, volume, kind);
    }
}

fn check(system: &str, names: &[&str], volume: &str, kind: VolumeKind) {
    let names: Vec<String> = names
        .iter()
        .map(|name| format!("{system}-{name}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let Some(disks) = Disks::open(&names) else {
        return;
    };
    assert_eq!(disks.kind(volume), Some(kind), "{volume}");
    disks.check_ntfs(volume);
}

/// The numbers that the database of the 2008 R2 disks has for its disks and volumes.
#[test]
fn windows_2008_getters() {
    let Some(disks) = Disks::open(&["2008r2-raid5-2"]) else {
        return;
    };
    let member = &disks.members[0];
    assert_eq!(member.group_name(), "WIN-ERRDJSBDAVF-Dg0");
    assert_eq!(member.disk_name(), Some("Disk8"));
    assert_eq!((member.sequence(), member.disks().count()), (39, 9));
    assert_eq!(member.data_offset(), 65570 * 512);
    let partition = member.partitions().next().expect("a partition");
    assert_eq!((partition.name, partition.volume), ("Disk8-01", "Volume4"));
    assert_eq!(partition.offset, (65570 + 94) * 512);
    let hints: Vec<_> = member.volumes().map(|volume| volume.drive_hint).collect();
    assert_eq!(hints, ["E:", "F:", "G:", "H:", "I:"].map(Some));
}
