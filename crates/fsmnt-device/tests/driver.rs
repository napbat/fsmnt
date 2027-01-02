//! What a driver of a kernel needs: requests at the same time, a small stack, no
//! allocation on the path of aligned requests, and an error if there is no memory.

use fsmnt_device::{
    AssembledVolume, BlockMap, DeviceMember, DeviceSet, DiskReader, LeadingGapReader, Mapping,
    ParityLayout, PartitionReader, Place, ReadAt, ReadSubstitutions, SecondParity, SectorReader,
    Segment, SourceMemberId, Syndrome, TolerantReader, WriteAt, detect_boot_sector_at,
};
use fsmnt_parser_core::io::{self, ErrorKind};
use fsmnt_testkit::{
    BlockingSource, FailingAllocator, Gate, count_allocations, fail_each_allocation,
    is_out_of_memory, stack_depth,
};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that a read may use. A thread of the Windows kernel has 24 KiB
/// for all layers. A build without optimization needs several times more than a
/// driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    16 * 1024
} else {
    4 * 1024
};

const CHUNK: usize = 4096;

/// The bytes of a source. No two sectors are equal.
fn bytes(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index / 512 * 31 + index).to_le_bytes()[0])
        .collect()
}

/// A file that takes only whole sectors, as the handle of a raw device.
struct Disk(std::sync::RwLock<Vec<u8>>);

impl Disk {
    fn new(bytes: Vec<u8>) -> Self {
        Self(std::sync::RwLock::new(bytes))
    }
}

impl ReadAt for Disk {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(offset.is_multiple_of(512) && buffer.len().is_multiple_of(512));
        self.0.read().expect("lock").read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.0.read().expect("lock").size()
    }
}

impl WriteAt for Disk {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        assert!(offset.is_multiple_of(512) && data.len().is_multiple_of(512));
        let start = usize::try_from(offset).expect("offset");
        self.0.write().expect("lock")[start..start + data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The readers between a filesystem and a device: a partition over whole sectors.
fn partition(disk: Disk) -> PartitionReader<SectorReader<Disk>> {
    let length = disk.size().expect("size");
    let sectors = SectorReader::new(disk, length, 512).expect("geometry");
    PartitionReader::new(sectors, 1024, length - 1024)
}

fn member(source: impl ReadAt + 'static) -> DeviceMember {
    let length = source.size().expect("size");
    let id = SourceMemberId::Synthetic(String::new());
    DeviceMember::new(id, Box::new(source), length, 512).expect("member")
}

/// A RAID 6 of zeros on four members, for which each parity is also zero.
fn raid(members: Vec<Option<DeviceMember>>) -> AssembledVolume {
    let places = (0..4).map(|member| Some(Place { member, offset: 0 }));
    let map = BlockMap::new(vec![Segment {
        start: 0,
        length: 8 * CHUNK as u64,
        mapping: Mapping::DoubleParity {
            chunk: CHUNK as u64,
            layout: ParityLayout::Last,
            second: SecondParity::AfterP,
            syndrome: Syndrome::AfterQ,
            first_stripe: 0,
            columns: places.collect(),
        },
    }]);
    AssembledVolume::new(map.expect("map"), members).expect("volume")
}

fn zeros() -> DeviceMember {
    member(vec![0_u8; 4 * CHUNK])
}

#[test]
fn an_aligned_request_needs_no_memory() {
    let partition = partition(Disk::new(bytes(64 * 1024)));
    let mut buffer = vec![0; 8192];
    let (result, count) = count_allocations(|| {
        partition.read_exact_at(4096, &mut buffer)?;
        partition.write_all_at(4096, &buffer)?;
        partition.flush()
    });
    result.expect("the request");
    assert_eq!(count, 0);
}

#[test]
fn a_small_request_uses_its_buffer_again() {
    let partition = partition(Disk::new(bytes(64 * 1024)));
    let mut buffer = [0; 700];
    let mut read = |offset| {
        let (result, count) = count_allocations(|| partition.read_exact_at(offset, &mut buffer));
        result.expect("read");
        count
    };
    assert_eq!(read(100), 1);
    assert_eq!([read(2100), read(5000), read(100)], [0; 3]);
}

#[test]
fn a_small_request_without_memory_is_an_error() {
    let count = fail_each_allocation(
        || partition(Disk::new(bytes(8192))),
        |partition| {
            partition.write_all_at(10, &[1; 600])?;
            let mut buffer = [0; 600];
            partition.read_exact_at(10, &mut buffer)?;
            assert_eq!(buffer, [1; 600]);
            Ok::<_, io::Error>(())
        },
        is_out_of_memory,
    );
    assert_eq!(count, 1);
}

#[test]
fn a_rebuild_without_memory_is_an_error() {
    let count = fail_each_allocation(
        || {
            (
                raid(vec![None, None, Some(zeros()), Some(zeros())]),
                vec![1; 2 * CHUNK],
            )
        },
        |(volume, mut buffer)| {
            volume.read_exact_at(0, &mut buffer)?;
            assert!(buffer.iter().all(|byte| *byte == 0));
            Ok::<_, io::Error>(())
        },
        is_out_of_memory,
    );
    assert_eq!(count, 2);
}

/// A member of a mirror or a RAID that has no memory now still has its bytes.
#[test]
fn a_member_without_memory_is_not_a_lost_member() {
    struct NoMemory;
    impl ReadAt for NoMemory {
        fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::OutOfMemory.into())
        }
        fn size(&self) -> io::Result<u64> {
            Ok(4 * CHUNK as u64)
        }
    }
    let volume = raid(vec![
        None,
        Some(member(NoMemory)),
        Some(zeros()),
        Some(zeros()),
    ]);
    let error = volume.read_at(0, &mut [0; 512]).expect_err("no memory");
    assert!(is_out_of_memory(&error));
}

#[test]
fn a_disk_opens_or_has_no_memory() {
    // An MBR with an extended partition that has one logical partition.
    let mut image = vec![0; 64 * 512];
    let mut entry = |sector: usize, kind, start, count| {
        let entry = &mut image[sector * 512 + 446..][..16];
        fsmnt_testkit::write_mbr_partition_entry(entry, kind, start, count);
        image[sector * 512 + 510..][..2].copy_from_slice(&[0x55, 0xaa]);
    };
    entry(0, 5, 8, 50);
    entry(8, 0x83, 2, 10);
    let count = fail_each_allocation(
        || (),
        |()| {
            let disk = DiskReader::new(&image)?;
            assert_eq!(disk.resolved_mbr_partitions().count(), 1);
            let partition = disk.resolved_mbr_partition_reader(0)?;
            detect_boot_sector_at(&partition, 0)
        },
        is_out_of_memory,
    );
    assert!(count > 3, "{count}");
}

#[test]
fn a_device_set_without_memory_is_an_error() {
    let named = |name: &str| {
        let id = SourceMemberId::Synthetic(name.to_owned());
        DeviceMember::new(id, Box::new([0_u8; 4].to_vec()), 4, 512).expect("member")
    };
    fail_each_allocation(
        || [named("one"), named("two")],
        |[first, second]| {
            let mut devices = DeviceSet::new(first);
            devices.push(second)?;
            assert_eq!(devices.into_members()?.len(), 2);
            Ok::<_, fsmnt_device::DeviceSetError>(())
        },
        |error| matches!(error, fsmnt_device::DeviceSetError::OutOfMemory(_)),
    );
}

#[test]
fn zeros_that_nobody_can_count_are_an_error() {
    let count = fail_each_allocation(
        || {
            let stats = Box::<ReadSubstitutions>::default();
            TolerantReader::with_stats(vec![1_u8; 100], 200, stats).expect("size")
        },
        |reader| reader.read_exact_at(50, &mut [0; 100]),
        is_out_of_memory,
    );
    assert_eq!(count, 1);
}

/// Shows that `reader` answers a request while another one waits for its device.
fn assert_parallel(gate: &Gate, reader: &dyn ReadAt) {
    let read = |offset| {
        let mut buffer = [0; 100];
        reader.read_exact_at(offset, &mut buffer).map(|()| buffer)
    };
    // Each of them needs a part of a sector.
    let (first, second) = gate.finishes_during(8192..8704, || read(8200), || read(700));
    let expected = bytes(16 * 1024);
    assert_eq!(first.expect("first")[..], expected[8200..8300]);
    assert_eq!(second.expect("second")[..], expected[700..800]);
}

#[test]
fn a_request_does_not_wait_for_another_one() {
    let source = || BlockingSource::new(bytes(16 * 1024));
    let length = 16 * 1024;

    let (disk, gate) = source();
    let sectors = SectorReader::new(disk, length, 512).expect("geometry");
    assert_parallel(&gate, &PartitionReader::new(sectors, 0, length));

    let (disk, gate) = source();
    assert_parallel(&gate, &LeadingGapReader::new(disk, 0).expect("size"));

    let (disk, gate) = source();
    let stats = ReadSubstitutions::default();
    let tolerant = TolerantReader::with_stats(disk, 0, &stats);
    assert_parallel(&gate, &tolerant.expect("size"));

    let (disk, gate) = source();
    let map = BlockMap::new(vec![Segment {
        start: 0,
        length,
        mapping: Mapping::Mirrored(vec![
            None,
            Some(Place {
                member: 0,
                offset: 0,
            }),
        ]),
    }]);
    let volume = AssembledVolume::new(map.expect("map"), vec![Some(member(disk))]);
    assert_parallel(&gate, &volume.expect("volume"));
}

#[test]
fn a_rebuild_does_not_wait_for_another_one() {
    let (disk, gate) = BlockingSource::new(vec![0_u8; 4 * CHUNK]);
    let volume = raid(vec![None, Some(zeros()), Some(member(disk)), Some(zeros())]);
    // The first chunk of each stripe is lost, and its parity is on the disk.
    let read = |offset| volume.read_exact_at(offset, &mut [1; 512]);
    let (first, second) = gate.finishes_during(0..512, || read(0), || read(2 * CHUNK as u64));
    first.expect("first");
    second.expect("second");
}

#[test]
fn a_read_uses_little_stack() {
    let disk = partition(Disk::new(bytes(64 * 1024)));
    let volume = raid(vec![None, None, Some(zeros()), Some(zeros())]);
    let reads: [(&str, &(dyn Fn() -> io::Result<()> + Sync)); 3] = [
        ("partition", &|| disk.read_exact_at(100, &mut [0; 600])),
        ("rebuild", &|| volume.read_exact_at(100, &mut [0; 600])),
        ("detection", &|| detect_boot_sector_at(&disk, 0).map(drop)),
    ];
    for (name, read) in reads {
        let (result, depth) = stack_depth(read);
        result.expect(name);
        assert!(depth < STACK_LIMIT, "{name}: {depth} bytes");
    }
}
