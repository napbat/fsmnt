//! Random operations on a volume and on a model of it in memory.

use std::collections::BTreeMap;

use fsmnt_parser_core::iter::FsTryIterator;

use crate::io::{Read, Seek, Write};
use crate::{
    Ext, ExtAttributeChange, ExtCreate, ExtError, ExtFileKind, ExtHandle, ExtTimestamp, ExtWriter,
};

pub(super) struct Random(u64);

impl Random {
    pub(super) const fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub(super) fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits") % limit
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Content {
    File(Vec<u8>),
    Link(Vec<u8>),
    Directory(BTreeMap<String, usize>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Object {
    pub(super) content: Content,
    pub(super) mode: u16,
    pub(super) owner: (u32, u32),
    pub(super) modified: ExtTimestamp,
}

/// What the volume must have.
#[derive(Clone, Debug)]
pub(super) struct Model {
    /// The first one is the root directory.
    pub(super) objects: Vec<Object>,
}

pub(super) const fn time(seconds: i64) -> ExtTimestamp {
    ExtTimestamp {
        seconds,
        nanoseconds: 0,
    }
}

pub(super) fn pattern(seed: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index * 7 + index / 251 + seed * 31 + 1).to_le_bytes()[0])
        .collect()
}

pub(super) fn walk(
    ext: &Ext,
    fs: &mut (impl Read + Seek),
    number: u32,
    objects: &mut BTreeMap<u32, usize>,
    model: &mut Model,
) -> Result<usize, ExtError> {
    if let Some(&index) = objects.get(&number) {
        return Ok(index);
    }
    let inode = ext.inode(fs, number)?;
    let index = model.objects.len();
    objects.insert(number, index);
    model.objects.push(Object {
        content: Content::File(Vec::new()),
        mode: inode.mode() & 0xFFF,
        owner: (inode.uid(), inode.gid()),
        modified: inode.mtime(),
    });
    let content = match inode.kind() {
        ExtFileKind::Directory => {
            let mut children = Vec::new();
            let mut entries = ext.directory_at(number).raw_entries(fs)?;
            while let Some(entry) = entries.try_next(fs)? {
                let name = String::from_utf8(entry.name_bytes().to_vec()).expect("a UTF-8 name");
                children.push((name, entry.inode_number()));
            }
            let mut list = BTreeMap::new();
            for (name, child) in children {
                let child = walk(ext, fs, child, objects, model)?;
                assert!(list.insert(name, child).is_none(), "a name is there twice");
            }
            Content::Directory(list)
        }
        ExtFileKind::Symlink => Content::Link(inode.read_symlink(fs)?),
        _ => {
            let size = usize::try_from(inode.size()).unwrap();
            let mut data = vec![0; size];
            let file = inode.open_file()?.into_positioned();
            assert_eq!(file.read_at(ext, fs, 0, &mut data)?, size);
            Content::File(data)
        }
    };
    model.objects[index].content = content;
    Ok(index)
}

impl Model {
    /// Reads a whole volume.
    pub(super) fn of(ext: &Ext, fs: &mut (impl Read + Seek)) -> Result<Self, ExtError> {
        let mut model = Self {
            objects: Vec::new(),
        };
        walk(ext, fs, 2, &mut BTreeMap::new(), &mut model)?;
        Ok(model)
    }

    pub(super) fn directory(&self, index: usize) -> &BTreeMap<String, usize> {
        match &self.objects[index].content {
            Content::Directory(list) => list,
            _ => panic!("object {index} is no directory"),
        }
    }

    fn directory_mut(&mut self, index: usize) -> &mut BTreeMap<String, usize> {
        match &mut self.objects[index].content {
            Content::Directory(list) => list,
            _ => panic!("object {index} is no directory"),
        }
    }

    fn data(&mut self, index: usize) -> &mut Vec<u8> {
        match &mut self.objects[index].content {
            Content::File(data) => data,
            _ => panic!("object {index} is no file"),
        }
    }

    /// The paths of all objects, with the same object again for each link.
    pub(super) fn paths(&self) -> Vec<(String, usize)> {
        let mut paths = vec![(String::new(), 0)];
        let mut next = 0;
        while let Some((path, index)) = paths.get(next).cloned() {
            if let Content::Directory(list) = &self.objects[index].content {
                for (name, &child) in list {
                    paths.push((format!("{path}/{name}"), child));
                }
            }
            next += 1;
        }
        paths
    }

    /// Compares two models. Hard links must lead to the same object in both.
    pub(super) fn difference(&self, other: &Self) -> Option<String> {
        let (mine, theirs) = (self.paths(), other.paths());
        let names = |paths: &[(String, usize)]| -> Vec<String> {
            paths.iter().map(|(path, _)| path.clone()).collect()
        };
        if names(&mine) != names(&theirs) {
            return Some(format!("names: {:?} / {:?}", names(&mine), names(&theirs)));
        }
        let mut same = BTreeMap::new();
        for ((path, a), (_, b)) in mine.iter().zip(&theirs) {
            if same.insert(*a, *b).is_some_and(|old| old != *b) {
                return Some(format!("links of {path}"));
            }
            let (a, b) = (&self.objects[*a], &other.objects[*b]);
            let content = match (&a.content, &b.content) {
                (Content::Directory(_), Content::Directory(_)) => true,
                (a, b) => a == b,
            };
            if !content {
                let sizes = [a, b].map(|object| match &object.content {
                    Content::File(data) => data.len(),
                    _ => 0,
                });
                return Some(format!("content of {path}: {sizes:?}"));
            }
            if (a.mode, a.owner, a.modified) != (b.mode, b.owner, b.modified) {
                let attributes = [a, b].map(|o| (o.mode, o.owner, o.modified));
                return Some(format!("attributes of {path}: {attributes:?}"));
            }
        }
        None
    }

    fn add(&mut self, parent: usize, name: &str, object: Object) -> usize {
        let now = object.modified;
        self.objects.push(object);
        let index = self.objects.len() - 1;
        self.directory_mut(parent).insert(name.into(), index);
        self.objects[parent].modified = now;
        index
    }
}

/// Runs random operations.
pub(super) struct Runner {
    pub(super) model: Model,
    random: Random,
    handles: Vec<(ExtHandle, usize)>,
    clock: i64,
    pub(super) largest_file: usize,
}

impl Runner {
    pub(super) fn new(model: Model, seed: u64) -> Self {
        Self {
            model,
            random: Random::new(seed),
            handles: Vec::new(),
            clock: 1_700_000_000,
            largest_file: 300_000,
        }
    }

    fn pick(&mut self, filter: impl Fn(&Content) -> bool) -> Option<(String, usize)> {
        let mut paths = self.model.paths();
        paths.retain(|(path, index)| {
            filter(&self.model.objects[*index].content) && !path.starts_with("/lost+found")
        });
        if paths.is_empty() {
            return None;
        }
        Some(paths.swap_remove(self.random.below(paths.len())))
    }

    fn name(&mut self) -> String {
        let length = match self.random.below(10) {
            0 => 200 + self.random.below(55),
            1..4 => 30 + self.random.below(60),
            _ => 1 + self.random.below(14),
        };
        let number = self.random.below(1 << 20);
        let mut name = format!("{number:x}");
        while name.len() < length {
            name.push(['a', 'e', 'i', 'k', 'n', 'o', 's', 't', 'u', 'z'][self.random.below(10)]);
        }
        name
    }

    fn create(&mut self) -> ExtCreate {
        ExtCreate {
            mode: [0o644, 0o600, 0o755, 0o4711][self.random.below(4)],
            uid: [0, 1000, 70_000][self.random.below(3)],
            gid: [0, 100, 1 << 20][self.random.below(3)],
            ..ExtCreate::default()
        }
    }

    /// Does one operation on both sides. Returns `false` if the volume is full.
    pub(super) fn step<T: Read + Write + Seek>(
        &mut self,
        volume: &ExtWriter,
        fs: &mut T,
    ) -> Result<bool, ExtError> {
        self.clock += 1;
        let now = time(self.clock);
        match self.try_step(volume, fs, now) {
            Err(ExtError::DiskFull | ExtError::NoFreeInodes) => Ok(false),
            result => result.map(|()| true),
        }
    }

    #[expect(clippy::too_many_lines, reason = "one arm for each operation")]
    fn try_step<T: Read + Write + Seek>(
        &mut self,
        volume: &ExtWriter,
        fs: &mut T,
        now: ExtTimestamp,
    ) -> Result<(), ExtError> {
        let is_directory = |content: &Content| matches!(content, Content::Directory(_));
        let is_file = |content: &Content| matches!(content, Content::File(_));
        let Some((parent, directory)) = self.pick(is_directory) else {
            return Ok(());
        };
        let create = self.create();
        let object = |content| Object {
            content,
            mode: create.mode,
            owner: (create.uid, create.gid),
            modified: now,
        };
        match self.random.below(24) {
            0..4 => {
                let name = self.name();
                if self.model.directory(directory).contains_key(&name) {
                    return Ok(());
                }
                let handle = volume.create_file(fs, format!("{parent}/{name}"), &create, now)?;
                let index = self
                    .model
                    .add(directory, &name, object(Content::File(Vec::new())));
                if self.handles.len() > 6 {
                    self.handles.remove(0);
                }
                self.handles.push((handle, index));
            }
            4..6 => {
                let name = self.name();
                if self.model.directory(directory).contains_key(&name) {
                    return Ok(());
                }
                volume.create_directory(fs, format!("{parent}/{name}"), &create, now)?;
                let content = Content::Directory(BTreeMap::new());
                self.model.add(directory, &name, object(content));
            }
            6 => {
                let name = self.name();
                if self.model.directory(directory).contains_key(&name) {
                    return Ok(());
                }
                let most = [70, 900][self.random.below(2)];
                let length = 1 + self.random.below(most);
                let target = vec![b'x'; length];
                volume.create_symlink(fs, format!("{parent}/{name}"), &target, &create, now)?;
                let mut link = object(Content::Link(target));
                link.mode = 0o777;
                self.model.add(directory, &name, link);
            }
            7 => {
                let name = self.name();
                let Some((path, index)) = self.pick(is_file) else {
                    return Ok(());
                };
                if self.model.directory(directory).contains_key(&name) {
                    return Ok(());
                }
                let file = volume.open(fs, path)?;
                volume.create_link(fs, &file, format!("{parent}/{name}"), now)?;
                self.model.directory_mut(directory).insert(name, index);
                self.model.objects[directory].modified = now;
            }
            8..10 => {
                let Some((path, index)) = self.pick(|_| true).filter(|(_, index)| *index != 0)
                else {
                    return Ok(());
                };
                let result = if is_directory(&self.model.objects[index].content) {
                    let result = volume.remove_directory(fs, &path, now);
                    if !self.model.directory(index).is_empty() {
                        assert!(matches!(result, Err(ExtError::DirectoryNotEmpty)));
                        return Ok(());
                    }
                    result
                } else {
                    volume.remove_file(fs, &path, now)
                };
                result?;
                let (parent, name) = path.rsplit_once('/').unwrap();
                let parent = self.index(parent);
                self.model.directory_mut(parent).remove(name);
                self.model.objects[parent].modified = now;
            }
            10..13 => self.rename(volume, fs, &parent, directory, now)?,
            13 => {
                let Some((path, index)) = self.pick(|_| true) else {
                    return Ok(());
                };
                let handle = volume.open(fs, &path)?;
                let modified = time(self.clock - 50_000_000);
                let change = ExtAttributeChange {
                    mode: Some(create.mode),
                    uid: Some(create.uid),
                    gid: Some(create.gid),
                    modified: Some(modified),
                    ..Default::default()
                };
                volume.set_attributes(fs, &handle, &change, now)?;
                let model = &mut self.model.objects[index];
                (model.mode, model.owner) = (create.mode, (create.uid, create.gid));
                model.modified = modified;
            }
            14 => volume.flush(fs)?,
            15 if !self.handles.is_empty() => {
                let index = self.random.below(self.handles.len());
                self.handles.remove(index);
            }
            _ => self.change_file(volume, fs, now)?,
        }
        Ok(())
    }

    fn index(&self, path: &str) -> usize {
        let paths = self.model.paths();
        paths.iter().find(|(other, _)| other == path).unwrap().1
    }

    fn rename<T: Read + Write + Seek>(
        &mut self,
        volume: &ExtWriter,
        fs: &mut T,
        parent: &str,
        directory: usize,
        now: ExtTimestamp,
    ) -> Result<(), ExtError> {
        let Some((from, index)) = self.pick(|_| true).filter(|(_, index)| *index != 0) else {
            return Ok(());
        };
        let names: Vec<String> = self.model.directory(directory).keys().cloned().collect();
        let name = if names.is_empty() || self.random.below(2) == 0 {
            self.name()
        } else {
            names[self.random.below(names.len())].clone()
        };
        let to = format!("{parent}/{name}");
        let result = volume.rename(fs, &from, &to, true, now);
        let (old_parent, old_name) = from.rsplit_once('/').unwrap();
        let old_parent = self.index(old_parent);
        let victim = self.model.directory(directory).get(&name).copied();
        let moves_directory = matches!(self.model.objects[index].content, Content::Directory(_));
        if moves_directory && format!("{parent}/").starts_with(&format!("{from}/")) {
            assert!(
                matches!(result, Err(ExtError::MoveIntoItself)),
                "{result:?}"
            );
            return Ok(());
        }
        if victim == Some(index) {
            return result;
        }
        if let Some(victim) = victim {
            let content = &self.model.objects[victim].content;
            match content {
                Content::Directory(_) if !moves_directory => {
                    assert!(matches!(result, Err(ExtError::IsADirectory { .. })));
                    return Ok(());
                }
                Content::Directory(list) if !list.is_empty() => {
                    assert!(matches!(result, Err(ExtError::DirectoryNotEmpty)));
                    return Ok(());
                }
                Content::File(_) | Content::Link(_) if moves_directory => {
                    assert!(matches!(result, Err(ExtError::NotADirectory { .. })));
                    return Ok(());
                }
                _ => {}
            }
        }
        result?;
        self.model.directory_mut(old_parent).remove(old_name);
        self.model.directory_mut(directory).insert(name, index);
        self.model.objects[old_parent].modified = now;
        self.model.objects[directory].modified = now;
        Ok(())
    }

    fn change_file<T: Read + Write + Seek>(
        &mut self,
        volume: &ExtWriter,
        fs: &mut T,
        now: ExtTimestamp,
    ) -> Result<(), ExtError> {
        let (handle, index) = if !self.handles.is_empty() && self.random.below(3) > 0 {
            self.handles[self.random.below(self.handles.len())].clone()
        } else {
            let Some((path, index)) = self.pick(|content| matches!(content, Content::File(_)))
            else {
                return Ok(());
            };
            (volume.open(fs, &path)?, index)
        };
        let old = self.model.data(index).len();
        if self.random.below(4) == 0 {
            let size = match self.random.below(3) {
                0 => 0,
                1 => self.random.below(old + 1),
                _ => old + self.random.below(20_000),
            };
            volume.set_size(fs, &handle, size as u64, now)?;
            self.model.data(index).resize(size, 0);
        } else {
            let offset = match self.random.below(4) {
                0 => old,
                1 => old + self.random.below(30_000),
                _ => self.random.below(old + 1),
            };
            let scale = [50, 5000, 60_000][self.random.below(3)];
            let length = 1 + self.random.below(scale);
            if offset + length > self.largest_file {
                return Ok(());
            }
            let data = pattern(self.random.below(200), length);
            let count = volume.write(fs, &handle, offset as u64, &data, now)?;
            let model = self.model.data(index);
            model.resize(old.max(offset + count), 0);
            model[offset..offset + count].copy_from_slice(&data[..count]);
        }
        self.model.objects[index].modified = now;
        let expected = self.model.data(index);
        let mut data = vec![0; expected.len() + 10];
        let count = volume.read(fs, &handle, 0, &mut data)?;
        assert_eq!(count, expected.len());
        assert!(data[..count] == expected[..], "a read after the change");
        Ok(())
    }

    /// Fills one directory with many files, and removes a part of them.
    pub(super) fn crowd<T: Read + Write + Seek>(
        &mut self,
        volume: &ExtWriter,
        fs: &mut T,
        count: usize,
    ) -> Result<(), ExtError> {
        self.clock += 1;
        let now = time(self.clock);
        let create = self.create();
        let name = self.name();
        let content = Content::Directory(BTreeMap::new());
        let object = |content| Object {
            content,
            mode: create.mode,
            owner: (create.uid, create.gid),
            modified: now,
        };
        volume.create_directory(fs, &name, &create, now)?;
        let directory = self.model.add(0, &name, object(content));
        for number in 0..count {
            let mut child = format!("{number}-{}", self.name());
            child.truncate(255);
            match volume.create_file(fs, format!("{name}/{child}"), &create, now) {
                Ok(_) => {}
                Err(ExtError::DiskFull | ExtError::NoFreeInodes) => return Ok(()),
                Err(error) => return Err(error),
            }
            self.model
                .add(directory, &child, object(Content::File(Vec::new())));
            if self.random.below(3) == 0 {
                let list = self.model.directory(directory);
                let old = list
                    .keys()
                    .nth(self.random.below(list.len()))
                    .unwrap()
                    .clone();
                volume.remove_file(fs, format!("{name}/{old}"), now)?;
                self.model.directory_mut(directory).remove(&old);
            }
        }
        Ok(())
    }

    /// Drops all handles, so that the volume can become clean.
    pub(super) fn close_files(&mut self) {
        self.handles.clear();
    }

    /// Compares the volume with the model.
    pub(super) fn compare(&self, ext: &Ext, fs: &mut (impl Read + Seek)) {
        let found = Model::of(ext, fs).unwrap();
        if let Some(difference) = self.model.difference(&found) {
            panic!("{difference}");
        }
    }
}
