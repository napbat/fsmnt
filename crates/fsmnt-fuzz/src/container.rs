//! VHD and VHDX files.

use fsmnt_image::{ImageFormat, VhdLayer, VhdxLayer, VirtualDisk, WritableLayer};
use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};
use fsmnt_testkit::checked_locks;

use crate::Script;
use crate::disk::Disk;
use crate::volume::read_places;

/// Reads a file, changes it, and compares what it then has.
///
/// # Panics
///
/// Panics if the library does, or if a byte that nothing wrote changed.
pub fn change(disks: &[Disk], script: Script<'_>) {
    let file = &disks[0];
    // The start can be damaged, so the format comes from the fixture too.
    let detected = ImageFormat::detect(file).ok();
    if let Ok(layer) = VhdLayer::open(file.clone()) {
        let _ = VirtualDisk::new(layer).map(|disk| read(&disk));
    }
    if let Ok(layer) = VhdxLayer::open(file.clone()) {
        let _ = VirtualDisk::new(layer).map(|disk| read(&disk));
    }
    match detected {
        Some(ImageFormat::Vhd) => {
            if let Ok(layer) = VhdLayer::open_for_changes(file.clone(), checked_locks()) {
                write(layer, script);
            }
        }
        Some(ImageFormat::Vhdx) => {
            if let Ok(layer) = VhdxLayer::open_for_changes(file.clone(), checked_locks(), [3; 16]) {
                write(layer, script);
            }
        }
        _ => {}
    }
}

fn read<L: fsmnt_image::ImageLayer>(disk: &VirtualDisk<L>) {
    let length = disk.size().unwrap_or(0);
    read_places(length, |offset, buffer| disk.read_at(offset, buffer).ok());
}

/// The part of the disk that the changes use, and the unit of a comparison.
const WINDOW: u64 = 4 << 20;
const UNIT: usize = 4096;

fn write<L: WritableLayer>(layer: L, mut script: Script<'_>) {
    let Ok(mut disk) = VirtualDisk::new(layer) else {
        return;
    };
    let window = disk.size().unwrap_or(0).min(WINDOW);
    let units = window / UNIT as u64;
    if units == 0 {
        return;
    }
    let content = |disk: &VirtualDisk<L>, unit: u64| {
        let mut bytes = [0; UNIT];
        let offset = unit * UNIT as u64;
        disk.read_exact_at(offset, &mut bytes).ok().map(|()| bytes)
    };
    // Every 16th unit, and the ones that change.
    let mut known: std::collections::BTreeMap<_, _> = (0..units)
        .step_by(16)
        .map(|unit| (unit, content(&disk, unit)))
        .collect();
    for _ in 0..16 {
        if script.is_empty() {
            break;
        }
        let place = u64::from(script.short());
        let kind = script.byte();
        if kind.is_multiple_of(8) {
            let _ = disk.flush();
            continue;
        }
        let unit = place % units;
        known.entry(unit).or_insert_with(|| content(&disk, unit));
        let start = usize::from(script.short()) % UNIT;
        let data = vec![kind; (usize::from(script.short()) % UNIT + 1).min(UNIT - start)];
        let result = disk.write_all_at(unit * UNIT as u64 + start as u64, &data);
        let old = known.get_mut(&unit).expect("an entry");
        match (result, &mut *old) {
            (Ok(()), Some(old)) => old[start..start + data.len()].copy_from_slice(&data),
            // A part of it can be there.
            _ => *old = None,
        }
    }
    let check = |disk: &VirtualDisk<L>| {
        for (unit, old) in &known {
            if let Some(old) = old
                && let Some(new) = content(disk, *unit)
            {
                assert!(*old == new, "the bytes at unit {unit} changed");
            }
        }
    };
    check(&disk);
    let _ = disk.close();
    check(&disk);
}
