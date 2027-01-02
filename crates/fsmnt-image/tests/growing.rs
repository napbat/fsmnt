//! Changes of VHD and VHDX files in memory: what threads, a crash and a failed
//! allocation leave.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use fsmnt_image::{
    ImageError, ImageLayer as _, NewVhd, NewVhdParent, NewVhdx, ParentPath, ParentPathKind,
    VhdIdentity, VhdLayer, VhdxError, VhdxLayer, VirtualDisk, WritableLayer,
};
use fsmnt_parser_core::io::{self, ReadAt, WriteAt};
use fsmnt_testkit::{
    BlockingSource, FailingAllocator, Random, checked_locks, fail_each_allocation, is_out_of_memory,
};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

const SECTOR: usize = 512;
const MIB: usize = 1024 * 1024;
const VHD_BLOCK: u32 = 512 * 1024;
const VHDX_BLOCK: u32 = 1024 * 1024;

/// What a file got, in its order.
#[derive(Clone, Debug)]
enum Event {
    Write(u64, Vec<u8>),
    Flush,
}

/// A file in memory that grows.
#[derive(Clone, Default)]
struct File {
    bytes: Arc<RwLock<Vec<u8>>>,
    events: Option<Arc<Mutex<Vec<Event>>>>,
}

impl File {
    fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Arc::new(RwLock::new(bytes)),
            events: None,
        }
    }

    fn recorded(bytes: Vec<u8>) -> Self {
        Self {
            events: Some(Arc::default()),
            ..Self::from_bytes(bytes)
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.bytes.read().expect("file").clone()
    }

    fn event_count(&self) -> usize {
        self.events
            .as_ref()
            .map_or(0, |events| events.lock().expect("events").len())
    }
}

impl ReadAt for File {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.bytes.read().expect("file").read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.bytes.read().expect("file").size()
    }
}

fn apply(bytes: &mut Vec<u8>, offset: u64, data: &[u8]) {
    let start = usize::try_from(offset).expect("a small file");
    let end = start + data.len();
    if bytes.len() < end {
        bytes.resize(end, 0);
    }
    bytes[start..end].copy_from_slice(data);
}

impl WriteAt for File {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        let mut bytes = self.bytes.write().expect("file");
        // The growth of the file in memory is not an allocation of the library.
        let end = usize::try_from(offset).expect("a small file") + data.len();
        if bytes.capacity() < end {
            return Err(fsmnt_parser_core::ErrorKind::WriteZero.into());
        }
        apply(&mut bytes, offset, data);
        if let Some(events) = &self.events {
            let event = Event::Write(offset, data.to_vec());
            events.lock().expect("events").push(event);
        }
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        if let Some(events) = &self.events {
            events.lock().expect("events").push(Event::Flush);
        }
        Ok(())
    }
}

fn empty() -> File {
    File::from_bytes(Vec::with_capacity(48 * MIB))
}

fn random_bytes(random: &mut Random, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| random.next().to_le_bytes()[0])
        .collect()
}

fn to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("a small value")
}

fn identity(number: u8) -> VhdIdentity {
    VhdIdentity {
        created: 1,
        unique_id: [number; 16],
    }
}

fn paths() -> [ParentPath; 1] {
    [ParentPath {
        kind: ParentPathKind::Relative,
        value: r".\base".to_string(),
    }]
}

/// A format, so that each test runs for both.
trait Format: Sized + WritableLayer {
    fn create(file: File, length: usize, number: u8) -> Self;
    fn create_child(file: File, parent: &Self, number: u8) -> Self;
    fn open(file: File) -> Result<Self, ImageError>;
    fn open_for_changes(file: File, number: u8) -> Result<Self, ImageError>;
}

impl Format for VhdLayer<File> {
    fn create(file: File, length: usize, number: u8) -> Self {
        let new = NewVhd {
            block_size: VHD_BLOCK,
            ..NewVhd::new(to_u64(length), identity(number))
        };
        VhdLayer::create(file, checked_locks(), &new).expect("new VHD")
    }

    fn create_child(file: File, parent: &Self, number: u8) -> Self {
        let place = NewVhdParent {
            paths: &paths(),
            modified: 0,
        };
        VhdLayer::create_child(file, checked_locks(), identity(number), parent, &place)
            .expect("child")
    }

    fn open(file: File) -> Result<Self, ImageError> {
        VhdLayer::open(file)
    }

    fn open_for_changes(file: File, _number: u8) -> Result<Self, ImageError> {
        VhdLayer::open_for_changes(file, checked_locks())
    }
}

impl Format for VhdxLayer<File> {
    fn create(file: File, length: usize, number: u8) -> Self {
        let new = NewVhdx {
            block_size: VHDX_BLOCK,
            ..NewVhdx::new(to_u64(length), [number; 16])
        };
        VhdxLayer::create(file, checked_locks(), &new).expect("new VHDX")
    }

    fn create_child(file: File, parent: &Self, number: u8) -> Self {
        VhdxLayer::create_child(file, checked_locks(), [number; 16], parent, &paths())
            .expect("child")
    }

    fn open(file: File) -> Result<Self, ImageError> {
        VhdxLayer::open(file)
    }

    fn open_for_changes(file: File, number: u8) -> Result<Self, ImageError> {
        VhdxLayer::open_for_changes(file, checked_locks(), [number; 16])
    }
}

/// An empty disk, or a child of a disk whose sectors have content here and there.
struct Setup<L> {
    parent: Option<File>,
    content: Vec<u8>,
    marker: std::marker::PhantomData<L>,
}

impl<L: Format> Setup<L> {
    fn new(length: usize, has_parent: bool) -> Self {
        let mut content = vec![0; length];
        let parent = has_parent.then(|| {
            let file = empty();
            let mut disk = VirtualDisk::new(L::create(file.clone(), length, 1)).expect("disk");
            let mut random = Random::new(7);
            for _ in 0..10 {
                let start = random.below(length / SECTOR - 200) * SECTOR;
                let size = random.below(100) * SECTOR + 1;
                let data = random_bytes(&mut random, size);
                disk.write_all_at(to_u64(start), &data).expect("write");
                content[start..start + data.len()].copy_from_slice(&data);
            }
            disk.close().expect("close");
            File::from_bytes(file.bytes())
        });
        Self {
            parent,
            content,
            marker: std::marker::PhantomData,
        }
    }

    fn create(&self, file: File) -> VirtualDisk<L> {
        match &self.parent {
            None => VirtualDisk::new(L::create(file, self.content.len(), 2)),
            Some(parent) => {
                let parent = L::open(parent.clone()).expect("parent");
                let child = L::create_child(file, &parent, 2);
                VirtualDisk::with_parent(child, VirtualDisk::new(parent).expect("parent"))
            }
        }
        .expect("disk")
    }

    fn with_parent(&self, layer: L) -> VirtualDisk<L> {
        match &self.parent {
            None => VirtualDisk::new(layer),
            Some(parent) => {
                let parent = L::open(parent.clone()).expect("parent");
                VirtualDisk::with_parent(layer, VirtualDisk::new(parent).expect("parent"))
            }
        }
        .expect("disk")
    }
}

fn read_all<L: Format>(disk: &VirtualDisk<L>) -> Vec<u8> {
    let mut content = vec![0xee; usize::try_from(disk.size().expect("size")).expect("size")];
    disk.read_exact_at(0, &mut content).expect("read");
    content
}

/// Each thread owns some stripes that start and end inside a sector, so the threads
/// share blocks and sectors, but no byte.
fn random_writes<L: Format>(has_parent: bool) {
    const LENGTH: usize = 6 * MIB;
    const STRIPE: usize = 3_333;
    const THREADS: usize = 8;

    let setup = Setup::<L>::new(LENGTH, has_parent);
    for round in 0..3_u8 {
        let file = empty();
        let mut disk = setup.create(file.clone());
        let models: Vec<_> = thread::scope(|scope| {
            let threads: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let (disk, setup) = (&disk, &setup);
                    scope.spawn(move || {
                        let mut random = Random::new(to_u64(thread * 3 + usize::from(round)) + 1);
                        let mut model = BTreeMap::new();
                        for step in 0..120 {
                            let stripes = LENGTH / STRIPE / THREADS;
                            let stripe = random.below(stripes) * THREADS + thread;
                            let start = stripe * STRIPE + random.below(STRIPE);
                            let end = (stripe + 1) * STRIPE;
                            let size = 1 + random.below(end - start);
                            let data = random_bytes(&mut random, size);
                            disk.write_all_at(to_u64(start), &data).expect("write");
                            let old = model
                                .entry(stripe)
                                .or_insert_with(|| setup.content[stripe * STRIPE..end].to_vec());
                            old[start % STRIPE..][..size].copy_from_slice(&data);
                            let mut read = vec![0; STRIPE];
                            disk.read_exact_at(to_u64(stripe * STRIPE), &mut read)
                                .expect("read");
                            assert!(read == *old, "stripe {stripe} in step {step}");
                            if step % 40 == thread {
                                disk.flush().expect("flush");
                            }
                        }
                        model
                    })
                })
                .collect();
            let join = |thread: thread::ScopedJoinHandle<'_, _>| thread.join().expect("thread");
            threads.into_iter().map(join).collect()
        });
        let mut expected = setup.content.clone();
        for (stripe, bytes) in models.into_iter().flatten() {
            expected[stripe * STRIPE..][..STRIPE].copy_from_slice(&bytes);
        }
        assert!(read_all(&disk) == expected);
        disk.close().expect("close");
        drop(disk);
        let layer = L::open(file).expect("open again");
        assert!(read_all(&setup.with_parent(layer)) == expected);
    }
}

#[test]
fn threads_change_a_growing_vhd() {
    random_writes::<VhdLayer<File>>(false);
}

#[test]
fn threads_change_a_differencing_vhd() {
    random_writes::<VhdLayer<File>>(true);
}

#[test]
fn threads_change_a_growing_vhdx() {
    random_writes::<VhdxLayer<File>>(false);
}

#[test]
fn threads_change_a_differencing_vhdx() {
    random_writes::<VhdxLayer<File>>(true);
}

/// A user request, with the number of file events before and after it.
enum Request {
    /// Sectors from the first number get this stamp.
    Write(usize, usize, u32),
    Flush,
}

fn stamp(sector: &[u8]) -> Option<u32> {
    let is_same = sector[4..] == sector[..sector.len() - 4];
    is_same.then(|| u32::from_le_bytes(*sector.first_chunk().expect("a sector")))
}

/// What a device can have after a crash: the writes before the last flush, and some
/// sectors of the later ones. It calls `check` with the number of complete events.
fn cut_each(
    start: Vec<u8>,
    events: &[Event],
    random: &mut Random,
    mut check: impl FnMut(usize, usize, File),
) {
    let mut durable = start;
    let mut waiting: Vec<(u64, &[u8])> = Vec::new();
    for cut in 0..=events.len() {
        for trial in 0..5 {
            let mut bytes = Vec::with_capacity(durable.len() + 8 * MIB);
            bytes.extend_from_slice(&durable);
            for (offset, data) in &waiting {
                let is_torn = trial > 2 && random.below(2) == 0;
                if trial > 0 && !is_torn && random.below(2) == 0 {
                    continue;
                }
                for (number, sector) in data.chunks(SECTOR).enumerate() {
                    if !is_torn || random.below(2) == 0 {
                        apply(&mut bytes, offset + to_u64(number * SECTOR), sector);
                    }
                }
            }
            check(cut, trial, File::from_bytes(bytes));
            if waiting.is_empty() {
                break;
            }
        }
        match events.get(cut) {
            Some(Event::Write(offset, data)) => waiting.push((*offset, data)),
            Some(Event::Flush) => {
                for (offset, data) in waiting.drain(..) {
                    apply(&mut durable, offset, data);
                }
            }
            None => {}
        }
    }
}

/// Cuts the writes of a file at each place, and also loses some sectors of the writes
/// that the device did not confirm.
fn crash<L: Format>(has_parent: bool, seed: u64) {
    const LENGTH: usize = 3 * MIB;

    let mut setup = Setup::<L>::new(LENGTH, false);
    if has_parent {
        let file = empty();
        let mut parent = VirtualDisk::new(L::create(file.clone(), LENGTH, 1)).expect("disk");
        let data = vec![1_u32.to_le_bytes(); 128 * 470].concat();
        parent
            .write_all_at(to_u64(100 * SECTOR), &data)
            .expect("write");
        parent.close().expect("close");
        setup.content[100 * SECTOR..][..data.len()].copy_from_slice(&data);
        setup.parent = Some(file);
    }
    let first = empty();
    setup.create(first.clone()).close().expect("close");
    let start = first.bytes();
    let mut recorded = Vec::with_capacity(48 * MIB);
    recorded.extend_from_slice(&start);
    let file = File::recorded(recorded);
    let layer = L::open_for_changes(file.clone(), 50).expect("open");
    let mut disk = setup.with_parent(layer);

    let mut random = Random::new(seed);
    let mut requests = Vec::new();
    for number in 2..16_u32 {
        let before = file.event_count();
        let request = if random.below(5) == 0 {
            disk.flush().expect("flush");
            Request::Flush
        } else {
            let first = random.below(LENGTH / SECTOR - 64);
            let count = 1 + random.below(64);
            let data = vec![number.to_le_bytes(); count * SECTOR / 4].concat();
            disk.write_all_at(to_u64(first * SECTOR), &data)
                .expect("write");
            Request::Write(first, count, number)
        };
        requests.push((before, file.event_count(), request));
    }
    let before = file.event_count();
    disk.close().expect("close");
    requests.push((before, file.event_count(), Request::Flush));
    let events = file.events.expect("events").lock().expect("events").clone();

    cut_each(start, &events, &mut random, |cut, trial, file| {
        check_cut(&setup, &requests, cut, file, (cut + trial) % 8 == 0);
    });
}

/// Checks that each sector has the content of the last complete flush or of a later
/// write, and that the file takes changes again.
fn check_cut<L: Format>(
    setup: &Setup<L>,
    requests: &[(usize, usize, Request)],
    cut: usize,
    file: File,
    must_repair: bool,
) {
    let mut allowed: Vec<Vec<u32>> = setup
        .content
        .as_chunks::<SECTOR>()
        .0
        .iter()
        .map(|sector| vec![stamp(sector).expect("a stamp")])
        .collect();
    for (before, after, request) in requests {
        match request {
            Request::Write(first, count, number) if *before <= cut => {
                for stamps in &mut allowed[*first..first + count] {
                    stamps.push(*number);
                }
            }
            Request::Flush if *after <= cut => {
                for stamps in &mut allowed {
                    stamps.drain(..stamps.len() - 1);
                }
            }
            _ => {}
        }
    }
    let check = |content: &[u8]| {
        for (index, (sector, stamps)) in content
            .as_chunks::<SECTOR>()
            .0
            .iter()
            .zip(&allowed)
            .enumerate()
        {
            let found = stamp(sector);
            assert!(
                found.is_some_and(|found| stamps.contains(&found)),
                "after {cut} events, sector {index} has {found:?} and not one of {stamps:?}"
            );
        }
    };
    let layer = L::open(file.clone()).unwrap_or_else(|error| panic!("cut {cut}: {error}"));
    let before = read_all(&setup.with_parent(layer));
    check(&before);

    if !must_repair {
        return;
    }
    let layer = L::open_for_changes(file.clone(), 60).expect("open for changes");
    let mut disk = setup.with_parent(layer);
    let mut expected = before;
    for sector in [5, 4_000] {
        let data = [0xab; 3 * SECTOR];
        disk.write_all_at(to_u64(sector * SECTOR + 9), &data)
            .expect("write");
        expected[sector * SECTOR + 9..][..data.len()].copy_from_slice(&data);
    }
    disk.close().expect("close");
    let layer = L::open(file).expect("open the repaired file");
    assert!(read_all(&setup.with_parent(layer)) == expected, "cut {cut}");
}

#[test]
fn a_crash_leaves_a_valid_vhd() {
    crash::<VhdLayer<File>>(false, 3);
    crash::<VhdLayer<File>>(true, 4);
}

#[test]
fn a_crash_leaves_a_valid_vhdx() {
    crash::<VhdxLayer<File>>(false, 5);
    crash::<VhdxLayer<File>>(true, 6);
}

/// The pages of a long table are in different entries of the log.
#[test]
fn a_crash_keeps_each_page_of_a_long_table() {
    let file = empty();
    <VhdxLayer<File> as Format>::create(file.clone(), 1024 * MIB, 1);
    let start = file.bytes();
    let mut recorded = Vec::with_capacity(16 * MIB);
    recorded.extend_from_slice(&start);
    let file = File::recorded(recorded);
    let layer = Format::open_for_changes(file.clone(), 2).expect("open");
    let mut disk: VirtualDisk<VhdxLayer<File>> = VirtualDisk::new(layer).expect("disk");
    let places = [0, 600, 1, 601, 2].map(|block| to_u64(block * MIB));
    let mut stored = Vec::new();
    for place in places {
        disk.write_all_at(place, &[7; SECTOR]).expect("write");
        // The close also stores a change, and removes the log after that.
        if place == places[4] {
            disk.close().expect("close");
        } else {
            disk.flush().expect("flush");
        }
        stored.push(file.event_count());
    }
    let events = file.events.expect("events").lock().expect("events").clone();
    cut_each(start, &events, &mut Random::new(1), |cut, _, file| {
        let disk = VirtualDisk::new(VhdxLayer::open(file).expect("open")).expect("disk");
        for (place, stored) in places.iter().zip(&stored) {
            let mut sector = [0; SECTOR];
            disk.read_exact_at(*place, &mut sector).expect("read");
            let is_there = sector == [7; SECTOR];
            assert!(
                is_there || *stored > cut,
                "after {cut} events, {place} is lost"
            );
        }
    });
}

#[test]
fn a_write_without_memory_is_an_error() {
    fn examine<L: Format>(setup: &Setup<L>, disk: &VirtualDisk<L>) -> io::Result<()> {
        // Inside a sector, over the end of a block, and then a flush.
        disk.write_all_at(100, b"start")?;
        disk.write_all_at(to_u64(MIB - 700), &[7; 1_400])?;
        disk.flush()?;
        let mut read = [0; 5];
        disk.read_exact_at(100, &mut read)?;
        assert_eq!((&read, setup.content.len()), (b"start", 3 * MIB));
        Ok(())
    }
    for has_parent in [false, true] {
        let setup = Setup::<VhdLayer<File>>::new(3 * MIB, has_parent);
        let count = fail_each_allocation(
            || setup.create(empty()),
            |disk| examine(&setup, &disk),
            is_out_of_memory,
        );
        assert!(count > 5, "{count}");
        let setup = Setup::<VhdxLayer<File>>::new(3 * MIB, has_parent);
        fail_each_allocation(
            || setup.create(empty()),
            |disk| examine(&setup, &disk),
            is_out_of_memory,
        );
    }
    fail_each_allocation(
        empty,
        |file| VhdLayer::create(file, checked_locks(), &NewVhd::new(1 << 20, identity(1))),
        |error| matches!(error, ImageError::OutOfMemory),
    );
    fail_each_allocation(
        empty,
        |file| VhdxLayer::create(file, checked_locks(), &NewVhdx::new(1 << 20, [1; 16])),
        |error| matches!(error, ImageError::OutOfMemory),
    );
}

#[test]
fn a_write_waits_for_no_other_block_and_no_flush() {
    let (file, gate) = BlockingSource::new(empty());
    let layer = VhdxLayer::create(
        file,
        checked_locks(),
        &NewVhdx::new(to_u64(8 * MIB), [1; 16]),
    )
    .expect("VHDX");
    let disk = VirtualDisk::new(layer).expect("disk");
    for block in [0, 2 * MIB] {
        disk.write_all_at(to_u64(block), &[1]).expect("write");
    }
    // The blocks start after the structures, which have 4 MiB.
    let first_block = to_u64(4 * MIB)..to_u64(6 * MIB);
    for length in [1, 64 * 1024] {
        let data = vec![2; length];
        let (first, second) = gate.finishes_during(
            first_block.clone(),
            || disk.write_all_at(8192, &data),
            || disk.write_all_at(to_u64(2 * MIB) + 8192, &data),
        );
        first.and(second).expect("both writes");
    }

    // A flush that waits for the log.
    disk.write_all_at(to_u64(4 * MIB), &[3]).expect("write");
    let log = to_u64(MIB)..to_u64(2 * MIB);
    let write = || disk.write_all_at(8192, &[4]);
    let (flush, write) = gate.finishes_during(log, || disk.flush(), write);
    flush.and(write).expect("the flush and the write");
}

#[test]
fn zeros_need_no_space() {
    fn examine<L: Format>() {
        let file = empty();
        let mut disk = VirtualDisk::new(L::create(file.clone(), 8 * MIB, 1)).expect("disk");
        let before = file.bytes().len();
        disk.write_all_at(3, &vec![0; 5 * MIB]).expect("write");
        disk.close().expect("close");
        assert_eq!(file.bytes().len(), before);
        let end = disk.write_at(to_u64(8 * MIB) - 2, b"end").expect("write");
        assert_eq!(end, 2, "a disk does not grow");
    }
    examine::<VhdLayer<File>>();
    examine::<VhdxLayer<File>>();
}

#[test]
fn a_child_does_not_accept_a_parent_that_changed() {
    let file = empty();
    VirtualDisk::new(<VhdxLayer<File> as Format>::create(
        file.clone(),
        2 * MIB,
        1,
    ))
    .expect("disk")
    .close()
    .expect("close");
    let open = || VhdxLayer::open(file.clone()).expect("open");
    let child = <VhdxLayer<File> as Format>::create_child(empty(), &open(), 2);
    assert!(child.accepts_parent(&open()));

    // An open for changes alone is no change.
    let parent = Format::open_for_changes(file.clone(), 3).expect("open");
    let mut parent: VirtualDisk<VhdxLayer<File>> = VirtualDisk::new(parent).expect("disk");
    let error =
        VhdxLayer::create_child(empty(), checked_locks(), [3; 16], parent.layer(), &paths());
    assert!(
        matches!(error, Err(ImageError::OpenParentForReading)),
        "{error:?}"
    );
    parent.write_all_at(0, &[0]).expect("write zeros");
    parent.close().expect("close");
    assert!(child.accepts_parent(&open()));
    parent.write_all_at(0, &[1]).expect("write");
    parent.close().expect("close");
    assert!(!child.accepts_parent(&open()));
}

#[test]
fn a_layer_for_reading_takes_no_changes() {
    let file = empty();
    <VhdLayer<File> as Format>::create(file.clone(), MIB, 1);
    let disk = VirtualDisk::new(VhdLayer::open(file).expect("open")).expect("disk");
    let error = disk
        .layer()
        .write_at(0, &[1])
        .expect_err("only for reading");
    assert!(matches!(error, ImageError::OpenedReadOnly), "{error:?}");
}

/// A new program could add a structure that a change must also update.
#[test]
fn an_unknown_required_structure_is_refused() {
    let file = empty();
    <VhdxLayer<File> as Format>::create(file.clone(), MIB, 1);
    let mut bytes = file.bytes();
    for table in [192 * 1024, 256 * 1024] {
        let table = &mut bytes[table..table + 64 * 1024];
        table.copy_within(48..80, 80);
        table[8] = 3;
        table[80] ^= 0xff;
        table[4..8].fill(0);
        let sum = fsmnt_parser_core::crc32c(table);
        table[4..8].copy_from_slice(&sum.to_le_bytes());
    }
    let error = VhdxLayer::open_for_changes(File::from_bytes(bytes), checked_locks(), [1; 16]);
    assert!(
        matches!(
            error,
            Err(ImageError::Vhdx(VhdxError::UnknownRequired {
                structure: "region",
                ..
            }))
        ),
        "{error:?}"
    );
}

/// Gives the second block of a file the place of the first one.
fn with_one_place<L: Format>(table: impl Fn(&[u8]) -> usize, entry: usize) {
    let file = empty();
    let disk = L::create(file.clone(), 4 * MIB, 1);
    let mut disk = VirtualDisk::new(disk).expect("disk");
    disk.write_all_at(0, &[1]).expect("write");
    disk.write_all_at(to_u64(MIB), &[2]).expect("write");
    disk.close().expect("close");
    L::open_for_changes(file.clone(), 2).expect("no overlap");

    let mut bytes = file.bytes();
    let table = table(&bytes);
    bytes.copy_within(table..table + 4, table + entry);
    L::open(File::from_bytes(bytes.clone())).expect("it can be read");
    let Err(error) = L::open_for_changes(File::from_bytes(bytes), 2) else {
        panic!("a write to one block would change the other one");
    };
    assert!(error.to_string().contains("overlap"), "{error}");
}

#[test]
fn blocks_with_one_place_do_not_change() {
    let vhd = |bytes: &[u8]| {
        let header = bytes[512 + 16..][..8].try_into().expect("eight bytes");
        usize::try_from(u64::from_be_bytes(header)).expect("a small file")
    };
    // The blocks have 512 KiB, so the one at 1 MiB has the third entry of four bytes.
    with_one_place::<VhdLayer<File>>(vhd, 8);

    let vhdx = |bytes: &[u8]| {
        // The GUID of the table of the blocks, in the table of the regions.
        let guid = [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42];
        let entries = &bytes[192 * 1024..][..4096];
        let entry = entries.windows(8).position(|window| window == guid);
        let place = &entries[entry.expect("the region") + 16..][..8];
        let place = u64::from_le_bytes(place.try_into().expect("eight bytes"));
        usize::try_from(place).expect("a small file")
    };
    with_one_place::<VhdxLayer<File>>(vhdx, 8);
}
