//! Many threads that use one volume, little memory and a small stack.

use std::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_testkit::{
    BlockingSource, DataSource, FailingAllocator, SharedImage, checked_locks, fail_each_allocation,
    is_out_of_memory, stress,
};

use super::check::check;
use super::format::{LAYOUTS, Layout, SINGLE};
use super::model::{NEW, pattern, time};
use crate::chunk::profile;
use crate::io::{ReadAt, WriteAt};
use crate::write::device::Blocks;
use crate::{BtrfsError, BtrfsHandle, BtrfsWriter};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// Two small nodes, and a mirror.
const FAST: [Layout; 2] = [LAYOUTS[1], LAYOUTS[4]];

fn open(images: &[SharedImage]) -> BtrfsWriter<SharedImage> {
    BtrfsWriter::new(images.to_vec(), checked_locks()).unwrap()
}

/// Ends the work, and checks the volume.
fn close<R: ReadAt + WriteAt>(volume: &BtrfsWriter<R>, images: &[SharedImage]) {
    volume.finish(time(9)).unwrap();
    assert_eq!(check(images), [0; 0]);
}

#[test]
fn threads_that_change_their_own_files_do_not_disturb_each_other() {
    for layout in FAST {
        let images = layout.format();
        let volume = open(&images);
        stress(6, 60, |thread, random| {
            let now = time(i64::try_from(random.below(1000)).unwrap());
            let name = |number: usize| format!("{thread}-{number}");
            let (path, other) = (name(random.below(4)), name(4 + random.below(4)));
            let data = pattern(random.below(200), 1 + random.below(40_000));
            let offset = random.below(5000);
            let file = match volume.create_file(&path, &NEW, now) {
                Ok(file) => file,
                Err(BtrfsError::AlreadyExists) => volume.open(&path).unwrap(),
                Err(error) => panic!("{error:?}"),
            };
            volume.set_size(&file, 0, now).unwrap();
            volume.write(&file, offset as u64, &data, now).unwrap();
            volume.rename(&path, &other, true, now).unwrap();
            if random.below(3) == 0 {
                volume.remove_file(&other, now).unwrap();
            }
            if random.below(8) == 0 {
                volume.flush().unwrap();
            }
            // The data stays also if the file has no name.
            let mut found = vec![1; offset + data.len() + 1];
            let count = volume.read(&file, 0, &mut found).unwrap();
            assert_eq!(count, offset + data.len());
            assert!(found[..offset].iter().all(|&byte| byte == 0));
            assert!(found[offset..count] == data);
        });
        close(&volume, &images);
    }
}

#[test]
fn threads_that_grow_one_file_keep_all_bytes() {
    for layout in FAST {
        // Each piece has one writer. Two small pieces share a sector.
        for piece in [700, 8192] {
            let images = layout.format();
            let volume = open(&images);
            let file = volume.create_file("file", &NEW, time(1)).unwrap();
            let next = AtomicUsize::new(0);
            stress(8, 40, |_, random| {
                let number = next.fetch_add(1, Ordering::Relaxed) ^ 7;
                let data = pattern(number, piece);
                let offset = (number * piece) as u64;
                volume.write(&file, offset, &data, time(2)).unwrap();
                if random.below(20) == 0 {
                    volume.flush().unwrap();
                }
                let mut found = vec![0; piece];
                let count = volume.read(&file, offset, &mut found).unwrap();
                assert!(count == piece && found == data);
                // Another piece has its data, or is still a hole.
                let other = random.below(320);
                let count = volume
                    .read(&file, (other * piece) as u64, &mut found)
                    .unwrap();
                let data = pattern(other, piece);
                assert!((0..count).all(|index| [0, data[index]].contains(&found[index])));
            });
            let mut found = vec![0; 320 * piece + 1];
            assert_eq!(volume.read(&file, 0, &mut found).unwrap(), 320 * piece);
            for number in 0..320 {
                assert!(found[number * piece..][..piece] == pattern(number, piece));
            }
            drop(file);
            close(&volume, &images);
        }
    }
}

/// The space of old data gets new data soon, because the volume is small.
#[test]
fn a_read_never_sees_the_data_of_another_file() {
    let images = Layout { size: 20, ..SINGLE }.format();
    let volume = open(&images);
    let store = |file: &BtrfsHandle, value: u8| {
        volume
            .write(file, 0, &vec![value; 300_000], time(2))
            .unwrap();
    };
    for name in ["a", "b"] {
        let file = volume.create_file(name, &NEW, time(1)).unwrap();
        store(&file, name.as_bytes()[0]);
    }
    stress(6, 100, |thread, random| {
        let name = ["a", "b"][random.below(2)];
        let value = name.as_bytes()[0];
        let Ok(file) = volume.open(name) else {
            return;
        };
        if thread < 3 {
            let mut found = vec![value; 300_000];
            let count = volume.read(&file, 0, &mut found).unwrap();
            assert!(found[..count].iter().all(|byte| [0, value].contains(byte)));
            return;
        }
        match random.below(4) {
            0 => store(&file, value),
            1 => volume
                .set_size(&file, random.below(300_000) as u64, time(3))
                .unwrap(),
            2 => volume.flush().unwrap(),
            _ => {
                let new = format!("new{thread}");
                let file = volume.create_file(&new, &NEW, time(4)).unwrap();
                store(&file, value);
                volume.rename(&new, name, true, time(5)).unwrap();
            }
        }
    });
    close(&volume, &images);
}

/// The space that a removal makes free is free after the reads that began before it. A
/// write that needs this space waits for them.
#[test]
fn a_write_to_a_full_volume_waits_for_a_read_of_old_data() {
    let images = Layout { size: 20, ..SINGLE }.format();
    let volume = open(&images);
    let file = volume.create_file("old", &NEW, time(1)).unwrap();
    let data = vec![1; 64 << 20];
    let size = volume.write(&file, 0, &data, time(1)).unwrap();
    assert!(size < data.len(), "the volume is full");
    drop(file);
    volume.flush().unwrap();

    let (begun, start) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let user = volume.users.begin().enter(&volume.metadata.share().space);
            begun.send(()).unwrap();
            // The read takes some time.
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(user.expect("nothing else uses the volume"));
        });
        start.recv().unwrap();
        volume.remove_file("old", time(2)).unwrap();
        let file = volume.create_file("new", &NEW, time(2)).unwrap();
        let written = volume.write(&file, 0, &data[..size / 2], time(2));
        assert_eq!(written.unwrap(), size / 2);
    });
    close(&volume, &images);
}

#[test]
fn a_rename_is_one_step_for_other_threads() {
    let images = SINGLE.format();
    let volume = open(&images);
    for name in ["d", "e"] {
        volume.create_directory(name, &NEW, time(1)).unwrap();
    }
    volume.create_file("d/file", &NEW, time(1)).unwrap();
    stress(4, 150, |thread, random| {
        if thread > 0 {
            let directory = volume.open(["d", "e"][random.below(2)]).unwrap();
            let mut count = 0;
            let add = |_: &crate::BtrfsListEntry<'_>| {
                count += 1;
                Ok(())
            };
            volume.list(&directory, 0, add).unwrap();
            assert!(count < 2);
            return;
        }
        let (from, to) = match volume.open("d/file") {
            Ok(_) => ("d/file", "e/file"),
            Err(_) => ("e/file", "d/file"),
        };
        volume.rename(from, to, false, time(2)).unwrap();
    });
    close(&volume, &images);
}

/// Returns the device and the place there of the first byte of a file.
fn place_of(volume: &BtrfsWriter<SharedImage>, file: &BtrfsHandle) -> (usize, u64) {
    let metadata = volume.metadata.share();
    let view = metadata.view(&volume.volume);
    let file = volume.node(file).unwrap().file;
    let root = view.root(file.tree).unwrap();
    let extent = view.file_extent(&root, file.inode, 0).unwrap().unwrap();
    let logical = extent.disk_logical + extent.extent_offset;
    let place = volume.volume.map(logical).unwrap().places()[0];
    (place.device, place.offset)
}

#[test]
fn a_write_that_waits_for_the_device_stops_nobody_else() {
    // Mixed groups have no range that is only for data.
    for layout in LAYOUTS.into_iter().filter(|layout| !layout.mixed) {
        let images = layout.format();
        let volume = open(&images);
        for name in ["first", "second"] {
            let file = volume.create_file(name, &NEW, time(1)).unwrap();
            volume
                .write(&file, 0, &pattern(1, 20_000), time(1))
                .unwrap();
        }
        volume.finish(time(1)).unwrap();
        // The same write goes to the same place on a copy of the volume.
        let volume = open(&super::crash::copy(&images));
        let first = volume.open("first").unwrap();
        volume.write(&first, 0, &[7; 4096], time(2)).unwrap();
        let (device, place) = place_of(&volume, &first);

        let mut data = 0..0;
        volume.volume.visit_chunks(&mut |chunk| {
            for stripe in &chunk.stripes {
                let end = stripe.offset + chunk.stripe_length();
                if stripe.device == device && (stripe.offset..end).contains(&place) {
                    data = stripe.offset..end;
                }
            }
        });
        let gates = images.iter().enumerate().map(|(index, image)| {
            let (source, gate) = BlockingSource::new(image.clone());
            let data = if index == device { data.clone() } else { 0..0 };
            (DataSource::new(source, data), gate)
        });
        let (sources, gates): (Vec<_>, Vec<_>) = gates.unzip();
        let volume = BtrfsWriter::new(sources, checked_locks()).unwrap();
        let (first, second) = (
            volume.open("first").unwrap(),
            volume.open("second").unwrap(),
        );
        let write = |file: &BtrfsHandle, offset| volume.write(file, offset, &[7; 4096], time(2));
        let others = || {
            // Another file: old sectors, new ones, and a part of a sector.
            write(&second, 0).unwrap();
            write(&second, 32_768).unwrap();
            volume.write(&second, 5, &[3; 9], time(2)).unwrap();
            volume.create_file("new", &NEW, time(2)).unwrap();
            volume.rename("first", "moved", false, time(2)).unwrap();
            // Another part of the same file.
            write(&first, 8192).unwrap();
            volume.flush().unwrap();
            let mut data = vec![0; 20_000];
            let count = volume.read(&first, 0, &mut data).unwrap();
            assert!(data[..4096] == pattern(1, 4096));
            count
        };
        let closed = place..place + 4096;
        let (written, read) =
            gates[device].finishes_during_write(closed, || write(&first, 0), others);
        assert_eq!((written.unwrap(), read), (4096, 20_000), "{layout:?}");
        drop((first, second));
        close(&volume, &images);
    }
}

#[test]
fn one_transaction_has_the_operations_of_all_threads() {
    let images = SINGLE.format();
    let volume = open(&images);
    let committed = || *volume.journal.share();
    let before = committed();
    stress(6, 5, |thread, random| {
        let name = format!("{thread}-{}", random.next());
        let file = volume.create_file(name, &NEW, time(1)).unwrap();
        volume.write(&file, 0, &[1; 5000], time(1)).unwrap();
    });
    assert_eq!(committed(), before);
    stress(6, 1, |_, _| volume.flush().unwrap());
    assert_eq!(committed(), before + 1);
    close(&volume, &images);
}

fn is_memory_error(error: &BtrfsError) -> bool {
    match error {
        BtrfsError::OutOfMemory => true,
        BtrfsError::Io(error) => is_out_of_memory(error),
        _ => false,
    }
}

/// Each operation one time.
fn work(volume: &BtrfsWriter<SharedImage>) -> crate::Result<()> {
    // Each allocation of the test itself would fail too.
    static DATA: [u8; 50_000] = [2; 50_000];

    let now = time(3);
    volume.create_directory("d", &NEW, now)?;
    for number in 0..20 {
        let mut name = [b'n'; 90];
        name[..3].copy_from_slice(&[b'd', b'/', b'a' + number]);
        volume.create_file(name, &NEW, now)?;
    }
    let file = volume.create_file("a", &NEW, now)?;
    for place in [0, 5000, 90_000] {
        volume.write(&file, place, &[1; 3000], now)?;
    }
    volume.write(&file, 8192, &DATA, now)?;
    volume.flush()?;
    volume.set_size(&file, 6000, now)?;
    volume.create_symlink("l", [b't'; 120], &NEW, now)?;
    volume.create_link("a", "d/b", now)?;
    volume.set_xattr(&file, "user.a", Some(&[1; 500]), now)?;
    volume.create_snapshot("", "s", false, [5; 16], now)?;
    volume.write(&file, 100, &[3; 9000], now)?;
    volume.rename("l", "d/b", true, now)?;
    volume.remove_file("a", now)?;
    volume.read(&file, 0, &mut [0; 100])?;
    volume.list(&volume.open("d")?, 0, |_| Ok(()))?;
    drop(file);
    volume.finish(now)
}

#[test]
fn an_operation_without_memory_is_an_error_and_has_no_effect() {
    for layout in [LAYOUTS[1], LAYOUTS[8]] {
        let empty = Layout { size: 16, ..layout }.format();
        fail_each_allocation(
            || {
                let images = super::crash::copy(&empty);
                (open(&images), images)
            },
            |(volume, images)| {
                let result = work(&volume);
                // The writer still works, and the volume has no damage.
                if result.is_err() {
                    volume.finish(time(4))?;
                    check(&images);
                }
                result
            },
            is_memory_error,
        );
    }
}

#[test]
fn an_open_needs_only_memory_that_can_fail() {
    fail_each_allocation(
        || LAYOUTS[4].format(),
        |images| BtrfsWriter::new(images, checked_locks()).map(drop),
        is_memory_error,
    );
}

#[test]
#[cfg(not(debug_assertions))]
fn each_operation_needs_little_stack() {
    // The writer needs 6 KiB at most. The heap of Windows needs 2 KiB more when it grows.
    const MOST: usize = 8 << 10;

    for layout in LAYOUTS {
        let images = layout.format();
        let (volume, depth) =
            fsmnt_testkit::stack_depth(|| BtrfsWriter::new(images, checked_locks()).unwrap());
        assert!(depth < MOST, "open: {depth} bytes, {layout:?}");
        let ((), depth) = fsmnt_testkit::stack_depth(|| work(&volume).unwrap());
        assert!(depth < MOST, "{depth} bytes, {layout:?}");
    }
}

/// The profiles with copies give each byte also without one device.
#[test]
fn damaged_copies_do_not_disturb_a_read() {
    for layout in LAYOUTS {
        let copies = |flags: u64| flags & profile::MASK & !profile::RAID0 != 0;
        if layout.devices < 2 || !copies(layout.data) || !copies(layout.metadata) {
            continue;
        }
        let images = layout.format();
        let volume = open(&images);
        let file = volume.create_file("file", &NEW, time(1)).unwrap();
        let data = pattern(5, 400_000);
        volume.write(&file, 0, &data, time(1)).unwrap();
        drop(file);
        volume.finish(time(2)).unwrap();
        // Only the superblock of the first device stays.
        images[0]
            .write_all_at(1 << 20, &vec![0xAA; 40 << 20])
            .unwrap();
        let volume = open(&images);
        let mut found = vec![0; data.len()];
        let file = volume.open("file").unwrap();
        assert_eq!(volume.read(&file, 0, &mut found).unwrap(), data.len());
        assert!(found == data, "{layout:?}");
    }
}
