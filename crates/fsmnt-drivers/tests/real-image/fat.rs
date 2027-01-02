//! Changes to FAT volumes through the driver, compared with a model in memory.

use std::collections::BTreeMap;
use std::io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex};

use chrono::{TimeZone, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::FilesystemOpenOptions;
use fsmnt_drivers::default_registry;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_vfs::{
    FsError, FsResult, MetadataChange, OpenedFile, TargetFilesystem, WritableFilesystem,
};

/// An image in memory that the test can open again.
#[derive(Clone)]
struct SharedImage {
    bytes: Arc<Mutex<Vec<u8>>>,
    position: u64,
}

impl SharedImage {
    fn new(image: Vec<u8>) -> Self {
        Self {
            bytes: Arc::new(Mutex::new(image)),
            position: 0,
        }
    }

    fn with<R>(&mut self, access: impl FnOnce(&mut Cursor<&mut [u8]>) -> R) -> R {
        let mut bytes = self.bytes.lock().expect("no test thread failed");
        let mut cursor = Cursor::new(bytes.as_mut_slice());
        cursor.set_position(self.position);
        let result = access(&mut cursor);
        self.position = cursor.position();
        result
    }
}

impl Read for SharedImage {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.with(|cursor| cursor.read(buffer))
    }
}

impl Write for SharedImage {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.with(|cursor| cursor.write(data))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for SharedImage {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.with(|cursor| cursor.seek(position))
    }
}

fn open_writable(image: &SharedImage, kind: DetectedBootSector) -> Box<dyn TargetFilesystem> {
    default_registry()
        .open_writable(
            Box::new(image.clone()),
            kind,
            &FilesystemOpenOptions::default(),
        )
        .expect("open the volume for writes")
}

fn writer(fs: &mut dyn TargetFilesystem) -> &mut dyn WritableFilesystem {
    fs.writer().expect("the volume is writable")
}

/// A repeatable source of numbers (splitmix64).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.0;
        value = (value ^ value >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ value >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^= value >> 31;
        let limit = u64::try_from(limit).expect("a small limit");
        usize::try_from(value % limit).expect("below the limit")
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        let start = self.below(251);
        (1..=251_u8).cycle().skip(start).take(length).collect()
    }
}

/// An open handle, and the content that it must have.
struct Handle {
    file: OpenedFile,
    content: usize,
}

/// What the volume must hold.
#[derive(Default)]
struct Model {
    /// Each path, with the index of its content, or `None` for a directory.
    paths: BTreeMap<String, Option<usize>>,
    /// The contents, also of removed files.
    contents: Vec<Vec<u8>>,
    handles: Vec<Handle>,
    names: usize,
}

impl Model {
    fn pick(&self, random: &mut Random, directory: bool) -> Option<String> {
        let paths: Vec<_> = self
            .paths
            .iter()
            .filter(|(_, content)| content.is_none() == directory)
            .map(|(path, _)| path)
            .collect();
        (!paths.is_empty()).then(|| paths[random.below(paths.len())].clone())
    }

    /// A path in a random directory that does not exist.
    fn new_path(&mut self, random: &mut Random) -> String {
        let parent = match random.below(4) {
            0 => String::new(),
            _ => self.pick(random, true).unwrap_or_default(),
        };
        self.names += 1;
        let number = self.names;
        let name = match random.below(7) {
            0 => format!("F{number}"),
            1 => format!("lower{number}.txt"),
            2 => format!("Mixed{number}.Txt"),
            3 => format!("A longer name with the number {number}.data"),
            4 => format!(".hidden.{number}.tar.gz"),
            5 => format!("größe {number} 日本語"),
            _ => format!("{number} {}", "long ".repeat(40).trim_end()),
        };
        format!("{parent}/{name}")
    }

    fn has_children(&self, path: &str) -> bool {
        let prefix = format!("{path}/");
        self.paths.keys().any(|path| path.starts_with(&prefix))
    }

    fn move_path(&mut self, from: &str, to: &str) {
        let prefix = format!("{from}/");
        let moved: Vec<_> = self
            .paths
            .keys()
            .filter(|path| *path == from || path.starts_with(&prefix))
            .cloned()
            .collect();
        for path in moved {
            let content = self.paths.remove(&path).expect("the path is there");
            self.paths
                .insert(format!("{to}{}", &path[from.len()..]), content);
        }
    }
}

/// Returns whether the change is done. A full volume is a valid answer.
fn is_done(result: FsResult<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(FsError::Io(error)) if error.kind() == ErrorKind::StorageFull => false,
        Err(error) => panic!("{error}"),
    }
}

fn write(model: &mut Model, fs: &mut dyn WritableFilesystem, random: &mut Random, handle: usize) {
    let Handle { file, content } = &mut model.handles[handle];
    let content = &mut model.contents[*content];
    let offset = match random.below(3) {
        0 => content.len(),
        1 => random.below(content.len() + 1),
        _ => random.below(content.len() + 10_000),
    };
    let length = 1 + random.below(20_000);
    let data = random.bytes(length);
    let position = u64::try_from(offset).expect("a small file");
    let mut count = 0;
    let result = fs.write_open_file(file, position, &data);
    if is_done(result.map(|written| count = written)) {
        content.resize(content.len().max(offset + count), 0);
        content[offset..offset + count].copy_from_slice(&data[..count]);
    }
}

fn resize(model: &mut Model, fs: &mut dyn WritableFilesystem, random: &mut Random) {
    let size = random.below(40_000);
    let wanted = u64::try_from(size).expect("a small file");
    if !model.handles.is_empty() && random.below(2) == 0 {
        let handle = random.below(model.handles.len());
        let Handle { file, content } = &mut model.handles[handle];
        if is_done(fs.set_open_file_size(file, wanted)) {
            model.contents[*content].resize(size, 0);
        }
    } else if let Some(path) = model.pick(random, false)
        && is_done(fs.set_file_size(&path, wanted))
    {
        let content = model.paths[&path].expect("a file");
        model.contents[content].resize(size, 0);
    }
}

fn rename(model: &mut Model, fs: &mut dyn WritableFilesystem, random: &mut Random) {
    let directory = random.below(3) == 0;
    let Some(from) = model.pick(random, directory) else {
        return;
    };
    let target_is_directory = random.below(4) == 0;
    let existing = model.pick(random, target_is_directory);
    let (to, replace) = match (random.below(4), existing) {
        (0, Some(existing)) => (existing, random.below(4) > 0),
        (1, _) => (from.to_uppercase(), false),
        _ => (model.new_path(random), random.below(2) == 0),
    };
    // Only the last name can change its case.
    let to = match (from.rsplit_once('/'), to.rsplit_once('/')) {
        (Some((parent, name)), Some((_, upper))) if name.to_uppercase() == upper => {
            format!("{parent}/{upper}")
        }
        _ => to,
    };

    let target = model.paths.get(&to).copied().filter(|_| to != from);
    let result = fs.rename(&from, &to, replace);
    if to.starts_with(&format!("{from}/")) {
        assert!(
            matches!(result, Err(FsError::InvalidPath(_))),
            "{from} {to}"
        );
        return;
    }
    match target {
        Some(_) if !replace => {
            assert!(matches!(result, Err(FsError::AlreadyExists(_))));
            return;
        }
        Some(None) if !directory => {
            assert!(matches!(result, Err(FsError::NotAFile(_))));
            return;
        }
        Some(Some(_)) if directory => {
            assert!(matches!(result, Err(FsError::NotADirectory(_))));
            return;
        }
        Some(None) if model.has_children(&to) => {
            assert!(matches!(result, Err(FsError::DirectoryNotEmpty(_))));
            return;
        }
        _ => {}
    }
    if is_done(result) {
        model.move_path(&from, &to);
    }
}

fn remove(model: &mut Model, fs: &mut dyn WritableFilesystem, random: &mut Random) {
    let directory = random.below(3) == 0;
    let Some(path) = model.pick(random, directory) else {
        return;
    };
    if directory {
        let result = fs.remove_directory(&path);
        if model.has_children(&path) {
            assert!(matches!(result, Err(FsError::DirectoryNotEmpty(_))));
            return;
        }
        result.expect("remove an empty directory");
    } else {
        fs.remove_file(&path).expect("remove a file");
    }
    model.paths.remove(&path);
}

fn step(model: &mut Model, fs: &mut dyn WritableFilesystem, random: &mut Random) {
    match random.below(20) {
        0..=3 => {
            let path = model.new_path(random);
            let mut file = None;
            if is_done(fs.create_file(&path).map(|created| file = Some(created))) {
                let content = model.contents.len();
                model.contents.push(Vec::new());
                model.paths.insert(path, Some(content));
                let file = file.expect("the file was created");
                model.handles.push(Handle { file, content });
                write(model, fs, random, model.handles.len() - 1);
            }
        }
        4 => {
            let path = model.new_path(random);
            if is_done(fs.create_directory(&path)) {
                model.paths.insert(path, None);
            }
        }
        5 => {
            if let Some(path) = model.pick(random, false) {
                let content = model.paths[&path].expect("a file");
                // The case does not matter.
                let file = fs
                    .open_writable(&path.to_ascii_uppercase())
                    .expect("open a file");
                model.handles.push(Handle { file, content });
            }
        }
        6..=10 if !model.handles.is_empty() => {
            let handle = random.below(model.handles.len());
            write(model, fs, random, handle);
        }
        11 | 12 => resize(model, fs, random),
        13..=15 => rename(model, fs, random),
        16 | 17 => remove(model, fs, random),
        _ if model.handles.len() > 5 => {
            let handle = random.below(model.handles.len());
            model.handles.swap_remove(handle);
        }
        _ => {}
    }
}

/// Compares each path, each size and each byte.
fn compare(model: &mut Model, fs: &mut dyn TargetFilesystem) {
    let mut found = BTreeMap::new();
    let mut directories = vec![String::new()];
    while let Some(directory) = directories.pop() {
        for entry in fs.read_dir(&directory).expect("list a directory") {
            let path = format!("{directory}/{}", entry.name);
            if entry.metadata.is_dir {
                directories.push(path.clone());
            }
            found.insert(path, (entry.metadata.is_dir, entry.metadata.size));
        }
    }
    let expected: BTreeMap<_, _> = model
        .paths
        .iter()
        .map(|(path, content)| {
            let size = content.map_or(0, |content| model.contents[content].len());
            let size = u64::try_from(size).expect("a small file");
            (path.clone(), (content.is_none(), size))
        })
        .collect();
    assert_eq!(found, expected);

    for (path, content) in &model.paths {
        if let Some(content) = content {
            let read = fs.read(path).expect("read a file");
            assert!(read == model.contents[*content], "{path} differs");
        }
    }
    for Handle { file, content } in &mut model.handles {
        let expected = &model.contents[*content];
        let mut read = vec![0; expected.len() + 1];
        let count = fs
            .read_open_file(file, 0, &mut read)
            .expect("read an open file");
        assert!(read[..count] == **expected, "{} differs", file.path());
    }
}

fn kind(bits: u32) -> DetectedBootSector {
    match bits {
        12 => DetectedBootSector::Fat12,
        16 => DetectedBootSector::Fat16,
        _ => DetectedBootSector::Fat32,
    }
}

/// Runs operations on a volume, and returns what it holds then.
fn change(image: &SharedImage, kind: DetectedBootSector, seed: u64, batches: usize) -> Model {
    let mut random = Random(seed);
    let mut model = Model::default();
    let mut fs = open_writable(image, kind);
    for batch in 0..batches {
        for _ in 0..40 {
            step(&mut model, writer(fs.as_mut()), &mut random);
        }
        compare(&mut model, fs.as_mut());
        if batch % 4 == 3 {
            // The removed files lose their space, also with an open handle.
            drop(fs);
            model.handles.clear();
            let mut reader = default_registry()
                .open(Box::new(image.clone()), kind)
                .expect("open the volume for reads");
            compare(&mut model, reader.as_mut());
            let free = reader.free_space();
            fs = open_writable(image, kind);
            assert_eq!(fs.notices(), [] as [String; 0], "the volume is clean");
            assert_eq!(fs.free_space(), free);
        }
    }
    drop(fs);
    model.handles.clear();
    model
}

/// Removes all files and directories, and returns the free space.
fn remove_all(image: &SharedImage, kind: DetectedBootSector, model: &Model) -> u64 {
    let mut fs = open_writable(image, kind);
    for (path, content) in model.paths.iter().rev() {
        match content {
            Some(_) => writer(fs.as_mut()).remove_file(path),
            None => writer(fs.as_mut()).remove_directory(path),
        }
        .expect("remove an object");
    }
    fs.free_space().expect("the free space")
}

/// Small volumes, so that the disk gets full, and large ones.
fn layouts() -> Vec<EmptyFat> {
    let layout = |bits, sector_size, sectors_per_cluster, clusters| EmptyFat {
        bits,
        sector_size,
        sectors_per_cluster,
        clusters,
        root_entries: 224,
    };
    vec![
        layout(12, 512, 1, 1000),
        layout(12, 512, 8, 4084),
        layout(12, 4096, 1, 300),
        layout(16, 512, 1, 4085),
        layout(16, 512, 4, 10_000),
        layout(16, 2048, 2, 5000),
        layout(32, 512, 1, 3000),
        layout(32, 512, 1, 66_000),
        layout(32, 1024, 4, 1000),
    ]
}

#[test]
fn random_changes_match_the_model() {
    std::thread::scope(|scope| {
        for (seed, layout) in (1..).zip(layouts()) {
            scope.spawn(move || {
                let image = SharedImage::new(layout.build());
                let kind = kind(layout.bits);
                let empty = open_writable(&image, kind).free_space();
                let empty = empty.expect("the free space");
                let model = change(&image, kind, seed, 16);
                let free = remove_all(&image, kind, &model);
                // The root directory of FAT32 keeps its clusters.
                let root = if layout.bits == 32 { 64 * 1024 } else { 0 };
                assert!(free <= empty && free + root >= empty, "{layout:?}");
            });
        }
    });
}

#[test]
fn attributes_and_times_survive() {
    let image = SharedImage::new(layouts()[3].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat16);
    let time = Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 6).unwrap();
    let change = MetadataChange {
        created: Some(time),
        modified: Some(time),
        // FAT cannot store this time, so it keeps the old one.
        accessed: Utc.timestamp_opt(0, 0).single(),
        readonly: Some(true),
        hidden: Some(true),
        system: None,
    };
    for path in ["file", "a directory"] {
        let fs = writer(fs.as_mut());
        if path == "file" {
            fs.create_file(path).expect("create a file");
        } else {
            fs.create_directory(path).expect("create a directory");
        }
        let before = fs.metadata(path).expect("read the metadata");
        fs.set_metadata(path, &change).expect("change it");
        let after = fs.metadata(path).expect("read the metadata");
        assert_eq!((after.created, after.modified), (Some(time), Some(time)));
        assert_eq!(after.accessed, before.accessed);
        assert_eq!(
            (after.readonly, after.hidden, after.system),
            (true, true, false)
        );
    }
    let result = writer(fs.as_mut()).open_writable("file");
    assert!(matches!(result, Err(FsError::PermissionDenied(_))));
}

#[test]
fn a_directory_handle_survives_a_rename() {
    let image = SharedImage::new(layouts()[0].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat12);
    writer(fs.as_mut()).create_directory("old").expect("create");
    writer(fs.as_mut()).create_file("old/file").expect("create");
    let mut directory = fs
        .open("old")
        .and_then(fsmnt_vfs::OpenedTarget::into_directory)
        .expect("open a directory");
    writer(fs.as_mut())
        .rename("old", "new", false)
        .expect("rename");
    let entries = fs
        .load_open_directory(&mut directory)
        .expect("list the open directory");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file");
}

#[test]
fn a_drive_letter_in_a_new_name_is_an_error() {
    let image = SharedImage::new(layouts()[0].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat12);
    let result = writer(fs.as_mut()).create_file("a:b");
    assert!(matches!(result, Err(FsError::InvalidPath(_))));
}
