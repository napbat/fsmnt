//! Filesystems.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use fsmnt_device::{DetectedBootSector, detect_boot_sector_at};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::default_registry;
use fsmnt_testkit::checked_locks;
use fsmnt_vfs::{
    AttributeWrite, DetailMask, FileRef, FsResult, MetadataChange, NoProgress, OpenedTarget,
    TargetFilesystem, WritableFilesystem,
};

use crate::Script;
use crate::disk::Disk;

/// The entries that one run looks at. An image can have more, and they give nothing new.
const ENTRIES: usize = 40;
/// The content of a file that the targets compare.
const CONTENT: usize = 32 * 1024;
/// The changes of one run.
const CHANGES: usize = 24;

fn options() -> FilesystemOpenOptions {
    // The key of the F2FS image.
    let key = FscryptKeySpec::v2((0..64).collect());
    FilesystemOpenOptions::default()
        .with_fscrypt_keys(vec![key])
        .with_locks(checked_locks())
}

/// Opens with the driver for the bytes that are there.
fn detected(disk: &Disk) -> Option<(DriverRegistry, DetectedBootSector)> {
    let detected = detect_boot_sector_at(disk, 0).ok()?;
    Some((default_registry(), detected))
}

fn open(disk: &Disk, options: &FilesystemOpenOptions) -> Option<Box<dyn TargetFilesystem>> {
    let (registry, detected) = detected(disk)?;
    registry
        .open_with_options(Box::new(disk.clone()), detected, options)
        .ok()
}

fn open_writable(disk: &Disk) -> Option<Box<dyn TargetFilesystem>> {
    let (registry, detected) = detected(disk)?;
    registry
        .open_writable(Box::new(disk.clone()), detected, &options())
        .ok()
}

/// Reads at the start, in the middle, at the end and far after it.
pub(crate) fn read_places(length: u64, mut read: impl FnMut(u64, &mut [u8]) -> Option<usize>) {
    let mut buffer = [0; 4096];
    for offset in [
        0,
        length / 2,
        length.saturating_sub(1000),
        length,
        u64::MAX - 5000,
    ] {
        let _ = read(offset, &mut buffer);
    }
}

/// Opens a volume and reads all that its driver tells. The script gives the options.
pub fn read(disks: &[Disk], mut script: Script<'_>) {
    let kind = script.byte();
    let mut options = options().with_journal_replay(kind & 1 == 0);
    if kind & 2 != 0 {
        options = options.with_salvage(true);
    }
    let Some(volume) = open(&disks[0], &options) else {
        return;
    };
    let volume = &*volume;
    let _ = volume.total_size();
    let _ = volume.free_space();
    let _ = volume.volume_uuid();
    let _ = volume.volume_info();
    let _ = volume.notices();
    for path in walk(volume).keys() {
        let _ = read_all(volume, path);
    }
    if let Ok(tree) = volume.tree() {
        for entry in tree.entries().rev().take(ENTRIES) {
            let _ = entry.path();
        }
    }
    let Ok(deleted) = volume.deleted_files(&mut NoProgress) else {
        return;
    };
    for file in deleted.iter().take(ENTRIES) {
        if let Ok(opened) = volume.open_deleted(file) {
            read_places(opened.metadata().size, |offset, buffer| {
                volume.read_open_file(&opened, offset, buffer).ok()
            });
        }
    }
}

/// Finds entries with their paths, and whether they are directories.
fn walk(volume: &dyn TargetFilesystem) -> BTreeMap<String, bool> {
    let mut found = BTreeMap::new();
    let mut waiting = vec![String::new()];
    while let Some(directory) = waiting.pop() {
        for entry in volume.read_dir(&directory).unwrap_or_default() {
            if found.len() == ENTRIES {
                return found;
            }
            let path = if directory.is_empty() {
                entry.name
            } else {
                format!("{directory}/{}", entry.name)
            };
            if entry.metadata.is_dir {
                waiting.push(path.clone());
            }
            found.insert(path, entry.metadata.is_dir);
        }
    }
    found
}

fn read_all(volume: &dyn TargetFilesystem, path: &str) -> FsResult<()> {
    let _ = volume.metadata(path);
    let _ = volume.read_link(path);
    let file = FileRef::Path(path);
    let _ = volume.details(file, DetailMask::all());
    let _ = volume.security_descriptor(file);
    let mut names = Vec::new();
    let _ = volume.list_attributes(file, &mut |attribute| {
        names.push(attribute.name.to_vec());
        if names.len() < 20 {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    for name in names {
        let _ = volume.read_attribute(file, &name, 0, &mut [0; 300]);
    }
    let mut names = Vec::new();
    let _ = volume.list_streams(file, &mut |stream| {
        names.push(stream.name.to_owned());
        if names.len() < 20 {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    for name in names {
        if let Ok(opened) = volume.open_stream(file, &name) {
            read_places(opened.metadata().size, |offset, buffer| {
                volume.read_open_file(&opened, offset, buffer).ok()
            });
        }
    }
    if let OpenedTarget::File(opened) = volume.open(path)? {
        read_places(opened.metadata().size, |offset, buffer| {
            volume.read_open_file(&opened, offset, buffer).ok()
        });
    }
    Ok(())
}

/// Puts files and directories into an empty volume.
pub(crate) fn fill(disk: &Disk) {
    let volume = open_writable(disk).expect("the fixture is a volume");
    let writer = volume.writer().expect("the volume can change");
    for directory in ["old", "old/below"] {
        writer.create_directory(directory).expect("a directory");
    }
    for (number, path) in ["first", "old/second with a long name", "old/below/third"]
        .into_iter()
        .enumerate()
    {
        let file = writer.create_file(path).expect("a file");
        let content =
            vec![b'a' + u8::try_from(number).expect("a small number"); 3000 * (number + 1)];
        writer
            .write_open_file(&file, 0, &content)
            .expect("the content");
    }
    for number in 0..12 {
        writer
            .create_file(&format!("old/small {number}"))
            .expect("a file");
    }
    writer.sync().expect("sync");
}

/// The start of each file. `None` is a file that cannot be read.
type Contents = BTreeMap<String, Option<Vec<u8>>>;

fn contents(volume: &dyn TargetFilesystem) -> Contents {
    // NTFS shows its own files too, which each change can touch.
    let paths = walk(volume)
        .into_iter()
        .filter(|(path, is_directory)| !is_directory && !path.starts_with('$'));
    paths
        .map(|(path, _)| {
            let content = content(volume, &path);
            (path, content)
        })
        .collect()
}

fn content(volume: &dyn TargetFilesystem, path: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; CONTENT];
    let count = volume.read_at(path, 0, &mut bytes).ok()?;
    bytes.truncate(count);
    Some(bytes)
}

/// Changes a volume. Files that the script does not touch must stay as they are, in this
/// volume and after the next open.
///
/// # Panics
///
/// Panics if the library does, or if another file changed.
pub fn change(disks: &[Disk], mut script: Script<'_>) {
    let Some(volume) = open_writable(&disks[0]) else {
        return;
    };
    let old = contents(&*volume);
    let paths: Vec<_> = walk(&*volume).into_keys().collect();
    let writer = volume.writer().expect("the volume was opened for changes");
    // A damaged volume can have two files with one space. So a change of an old file can
    // change others too, and only changes of new files are compared.
    let mut is_compared = true;
    for _ in 0..CHANGES {
        if script.is_empty() {
            break;
        }
        let pick = |number: u8| {
            let number = usize::from(number);
            match number % 16 {
                0..=7 => (format!("new {}", number % 8), true),
                8..=11 => (format!("new directory/{}", number % 4), true),
                12 | 13 => ("new directory".to_owned(), true),
                _ if paths.is_empty() => ("new 0".to_owned(), true),
                _ => (paths[number / 16 % paths.len()].clone(), false),
            }
        };
        let kind = script.byte();
        let (path, is_new) = pick(script.byte());
        let (other, is_other_new) = pick(script.byte());
        is_compared &= is_new && (is_other_new || kind % 12 != 6);
        // An error is a normal result.
        let _ = one_change(&*volume, writer, kind, (&path, &other), &mut script);
    }
    let _ = writer.sync();
    if is_compared {
        compare(&old, &*volume, "in the volume");
    }
    drop(volume);
    if is_compared && let Some(volume) = open(&disks[0], &options()) {
        compare(&old, &*volume, "after the next open");
    }
}

fn one_change(
    volume: &dyn TargetFilesystem,
    writer: &dyn WritableFilesystem,
    kind: u8,
    (path, other): (&str, &str),
    script: &mut Script<'_>,
) -> FsResult<()> {
    match kind % 12 {
        0 => {
            let file = writer.create_file(path)?;
            writer.write_open_file(&file, 0, &vec![kind; usize::from(script.short())])?;
        }
        1 | 2 => {
            let file = writer.open_writable(path)?;
            let offset = u64::from(script.short()) << (kind / 12 % 8);
            writer.write_open_file(&file, offset, &vec![kind; usize::from(script.short())])?;
            let _ = volume.read_open_file(&file, offset / 2, &mut [0; 2000])?;
        }
        3 => writer.create_directory("new directory")?,
        4 => writer.remove_file(path)?,
        5 => writer.remove_directory(path)?,
        6 => writer.rename(path, other, kind >= 128)?,
        7 => writer.set_file_size(path, u64::from(script.short()) << (kind / 12 % 8))?,
        8 => writer.sync()?,
        9 => {
            let size = usize::from(script.byte()) * 8;
            let value = vec![kind; size];
            writer.set_attribute(
                FileRef::Path(path),
                b"user.a",
                &value,
                AttributeWrite::CreateOrReplace,
            )?;
        }
        10 => {
            let change = MetadataChange {
                readonly: Some(kind >= 128),
                ..MetadataChange::default()
            };
            writer.set_metadata(path, &change)?;
        }
        _ => {
            let file = writer.open_stream_writable(FileRef::Path(path), "stream", true)?;
            writer.write_open_file(&file, 0, &vec![kind; usize::from(script.short())])?;
        }
    }
    Ok(())
}

fn compare(old: &Contents, volume: &dyn TargetFilesystem, place: &str) {
    for (path, old) in old {
        if let Some(old) = old {
            let new = content(volume, path);
            // To refuse a damaged volume is right too.
            if let Some(new) = new {
                assert!(*old == new, "{path} changed {place}");
            }
        }
    }
}
