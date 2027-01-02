//! Random operations on a volume and on a model of it in memory.

use std::collections::BTreeMap;

use fsmnt_testkit::Random;

use crate::io::{ReadAt, WriteAt};
use crate::write::attributes::records;
use crate::{
    Btrfs, BtrfsAttributeChange, BtrfsCreate, BtrfsEntry, BtrfsError, BtrfsFileType, BtrfsHandle,
    BtrfsTimestamp, BtrfsWriter, DiskKey,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Content {
    File(Vec<u8>),
    Link(Vec<u8>),
    Directory(BTreeMap<String, usize>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Object {
    pub(super) content: Content,
    pub(super) mode: u32,
    pub(super) owner: (u32, u32),
    pub(super) modified: BtrfsTimestamp,
    pub(super) attributes: BTreeMap<String, Vec<u8>>,
}

/// What the volume must have.
#[derive(Clone, Debug)]
pub(super) struct Model {
    /// The first one is the root directory.
    pub(super) objects: Vec<Object>,
}

pub(super) fn time(seconds: i64) -> BtrfsTimestamp {
    BtrfsTimestamp::new(seconds, 5).expect("less than a second")
}

pub(super) fn pattern(seed: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index * 7 + index / 251 + seed * 31 + 1).to_le_bytes()[0])
        .collect()
}

pub(super) const NEW: BtrfsCreate = BtrfsCreate {
    mode: 0o640,
    uid: 1000,
    gid: 100,
};

/// Reads a file or directory with the reader of this crate.
fn walk<R: ReadAt>(
    volume: &Btrfs<R>,
    entry: BtrfsEntry,
    known: &mut BTreeMap<(u64, u64), usize>,
    model: &mut Model,
) -> Result<usize, BtrfsError> {
    let id = (entry.tree_id(), entry.object_id());
    if let Some(&index) = known.get(&id) {
        return Ok(index);
    }
    let inode = volume.inode(entry)?;
    let index = model.objects.len();
    known.insert(id, index);
    let root = volume.lookup_tree_root(id.0)?;
    let items = volume.collect_items(
        root,
        DiskKey::range_start(id.1, 24),
        DiskKey::range_end(id.1, 24),
    )?;
    let mut attributes = BTreeMap::new();
    for item in items {
        for record in records(item.key, &item.data) {
            let record = record?;
            let name = String::from_utf8(record.name.to_vec()).expect("a UTF-8 name");
            attributes.insert(name, record.value.to_vec());
        }
    }
    model.objects.push(Object {
        content: Content::File(Vec::new()),
        mode: inode.mode() & 0o7777,
        owner: (inode.user_id(), inode.group_id()),
        modified: inode.modified(),
        attributes,
    });
    let content = match inode.file_type() {
        BtrfsFileType::Directory => {
            let mut list = BTreeMap::new();
            for child in volume.read_dir(entry)? {
                let name = String::from_utf8(child.name().to_vec()).expect("a UTF-8 name");
                let found = volume.lookup(entry, child.name())?;
                assert_eq!(found, child.entry());
                // Another subvolume has a model of its own.
                if found.tree_id() != entry.tree_id() {
                    continue;
                }
                let child = walk(volume, found, known, model)?;
                assert!(list.insert(name, child).is_none(), "a name is there twice");
            }
            Content::Directory(list)
        }
        BtrfsFileType::SymbolicLink => Content::Link(volume.read_file(entry)?),
        _ => Content::File(volume.read_file(entry)?),
    };
    model.objects[index].content = content;
    Ok(index)
}

impl Model {
    /// Reads a subvolume, without the ones below it.
    pub(super) fn of<R: ReadAt>(volume: &Btrfs<R>, subvolume: u64) -> Result<Self, BtrfsError> {
        let mut model = Self {
            objects: Vec::new(),
        };
        let root = volume.subvolume_root(subvolume)?;
        walk(volume, root, &mut BTreeMap::new(), &mut model)?;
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
                (Content::Directory(_), Content::Directory(_)) => None,
                (Content::File(a), Content::File(b)) if a != b => {
                    let first = a.iter().zip(b).position(|(a, b)| a != b);
                    Some(format!("{} / {} bytes, first {first:?}", a.len(), b.len()))
                }
                (a, b) if a != b => Some("kind or target".into()),
                _ => None,
            };
            if let Some(content) = content {
                return Some(format!("content of {path}: {content}"));
            }
            if (a.mode, a.owner, a.modified) != (b.mode, b.owner, b.modified) {
                let attributes = [a, b].map(|o| (o.mode, o.owner, o.modified));
                return Some(format!("attributes of {path}: {attributes:?}"));
            }
            if a.attributes != b.attributes {
                return Some(format!("extended attributes of {path}"));
            }
        }
        None
    }

    fn add(&mut self, parent: usize, name: &str, object: Object) -> usize {
        let now = object.modified;
        self.objects.push(object);
        let index = self.objects.len() - 1;
        self.link(parent, name, index, now);
        index
    }

    fn link(&mut self, parent: usize, name: &str, index: usize, now: BtrfsTimestamp) {
        self.directory_mut(parent).insert(name.into(), index);
        self.objects[parent].modified = now;
    }
}

/// Runs random operations.
pub(super) struct Runner<'v, R> {
    pub(super) volume: &'v BtrfsWriter<R>,
    pub(super) model: Model,
    pub(super) random: Random,
    now: i64,
    /// Open files, which can have no name any more.
    open: Vec<(BtrfsHandle, usize)>,
    /// The largest file.
    pub(super) largest: usize,
    /// The number of names in a directory.
    pub(super) names: usize,
}

fn is_full(error: &BtrfsError) -> bool {
    matches!(error, BtrfsError::DiskFull)
}

impl<'v, R: ReadAt + WriteAt> Runner<'v, R> {
    pub(super) fn new(volume: &'v BtrfsWriter<R>, model: Model, seed: u64) -> Self {
        Self {
            volume,
            model,
            random: Random::new(seed),
            now: 1_000_000,
            open: Vec::new(),
            largest: 60_000,
            names: 12,
        }
    }

    fn pick(&mut self, wanted: impl Fn(&Content) -> bool) -> Option<(String, usize)> {
        let paths: Vec<_> = self
            .model
            .paths()
            .into_iter()
            .filter(|(_, index)| wanted(&self.model.objects[*index].content))
            .collect();
        (!paths.is_empty()).then(|| paths[self.random.below(paths.len())].clone())
    }

    /// A directory, and a name in it that can exist.
    fn pick_name(&mut self) -> (String, usize, String) {
        let (path, parent) = self
            .pick(|content| matches!(content, Content::Directory(_)))
            .expect("the root directory");
        let number = self.random.below(self.names);
        let name = if number % 4 > 0 {
            format!("n{number}")
        } else {
            format!("a long name {number} {}", "x".repeat(number * 7 % 220))
        };
        (path, parent, name)
    }

    fn length(&mut self) -> usize {
        match self.random.below(5) {
            0 => self.random.below(200),
            1 => self.random.below(5000),
            2 => 4096 * self.random.below(5),
            _ => self.random.below(self.largest),
        }
    }

    /// Does one operation. Returns an error only if the volume is full, and then nothing
    /// changed.
    pub(super) fn step(&mut self) -> Result<(), BtrfsError> {
        self.now += 1;
        let now = time(self.now);
        match self.random.below(20) {
            0..=3 => self.create(now),
            4..=8 => self.write(now),
            9 => self.set_size(now),
            10 | 11 => self.remove(now),
            12 | 13 => self.rename(now),
            14 => self.link(now),
            15 => self.attributes(now),
            16 => self.extended_attributes(now),
            17 => self.read(),
            18 => {
                if self.random.below(4) == 0 {
                    self.volume.flush()?;
                }
                Ok(())
            }
            _ => {
                let keep = self.random.below(4);
                self.open.truncate(keep);
                Ok(())
            }
        }
    }

    fn create(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let (directory, parent, name) = self.pick_name();
        let path = format!("{directory}/{name}");
        let kind = self.random.below(5);
        let exists = self.model.directory(parent).contains_key(&name);
        let target = pattern(kind, 1 + self.random.below(300));
        let target: Vec<u8> = target.into_iter().map(|byte| byte | 1).collect();
        let result = match kind {
            0 => self
                .volume
                .create_directory(&path, &NEW, now)
                .map(|()| None),
            1 => self
                .volume
                .create_symlink(&path, &target, &NEW, now)
                .map(|()| None),
            _ => self.volume.create_file(&path, &NEW, now).map(Some),
        };
        if exists {
            assert!(matches!(result, Err(BtrfsError::AlreadyExists)));
            return Ok(());
        }
        let handle = result?;
        let object = Object {
            content: match kind {
                0 => Content::Directory(BTreeMap::new()),
                1 => Content::Link(target),
                _ => Content::File(Vec::new()),
            },
            mode: if kind == 1 { 0o777 } else { NEW.mode },
            owner: (NEW.uid, NEW.gid),
            modified: now,
            attributes: BTreeMap::new(),
        };
        let index = self.model.add(parent, &name, object);
        if let Some(handle) = handle.filter(|_| self.open.len() < 6) {
            self.open.push((handle, index));
        }
        Ok(())
    }

    /// An open file: one that stays open, or one with a name.
    fn pick_open(&mut self) -> Option<(BtrfsHandle, usize)> {
        if !self.open.is_empty() && self.random.below(2) == 0 {
            let index = self.random.below(self.open.len());
            return Some(self.open[index].clone());
        }
        let (path, index) = self.pick(|content| matches!(content, Content::File(_)))?;
        Some((self.volume.open(&path).expect("open"), index))
    }

    fn write(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let Some((handle, index)) = self.pick_open() else {
            return Ok(());
        };
        let length = self.length();
        let size = self.model.data(index).len();
        let offset = match self.random.below(4) {
            0 => size,
            1 => 4096 * self.random.below(self.largest / 4096),
            2 => 0,
            _ => self.random.below(self.largest),
        };
        let data = pattern(self.random.below(1000), length);
        let count = match self.volume.write(&handle, offset as u64, &data, now) {
            Ok(count) => count,
            Err(error) if is_full(&error) => 0,
            Err(error) => panic!("{error:?}"),
        };
        if count > 0 {
            let all = self.model.data(index);
            if all.len() < offset + count {
                all.resize(offset + count, 0);
            }
            all[offset..offset + count].copy_from_slice(&data[..count]);
            self.model.objects[index].modified = now;
        }
        if count < length {
            return Err(BtrfsError::DiskFull);
        }
        Ok(())
    }

    fn set_size(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let Some((handle, index)) = self.pick_open() else {
            return Ok(());
        };
        let size = self.length();
        self.volume.set_size(&handle, size as u64, now)?;
        self.model.data(index).resize(size, 0);
        self.model.objects[index].modified = now;
        Ok(())
    }

    fn remove(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let Some((path, index)) = self.pick(|_| true).filter(|(path, _)| !path.is_empty()) else {
            return Ok(());
        };
        let (parent, name) = path.rsplit_once('/').expect("a path");
        let result = match &self.model.objects[index].content {
            Content::Directory(list) if list.is_empty() => self.volume.remove_directory(&path, now),
            Content::Directory(_) => {
                let result = self.volume.remove_directory(&path, now);
                assert!(matches!(result, Err(BtrfsError::DirectoryNotEmpty)));
                return Ok(());
            }
            _ => self.volume.remove_file(&path, now),
        };
        result?;
        let parent = self.index_of(parent);
        self.model.directory_mut(parent).remove(name);
        self.model.objects[parent].modified = now;
        Ok(())
    }

    fn index_of(&self, path: &str) -> usize {
        let paths = self.model.paths();
        let found = paths.iter().find(|(other, _)| other == path);
        found.expect("the path exists").1
    }

    fn rename(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let Some((from, index)) = self.pick(|_| true).filter(|(path, _)| !path.is_empty()) else {
            return Ok(());
        };
        let (directory, parent, name) = self.pick_name();
        let to = format!("{directory}/{name}");
        let replace = self.random.below(3) > 0;
        let victim = self.model.directory(parent).get(&name).copied();
        let result = self.volume.rename(&from, &to, replace, now);
        if format!("{to}/").starts_with(&format!("{from}/")) && to != from {
            assert!(matches!(result, Err(BtrfsError::MoveIntoItself)));
            return Ok(());
        }
        if to == from || replace && victim == Some(index) {
            return result;
        }
        if let Some(victim) = victim {
            let is_directory =
                |index: usize| matches!(self.model.objects[index].content, Content::Directory(_));
            let expected = if !replace {
                matches!(result, Err(BtrfsError::AlreadyExists))
            } else if is_directory(index) && !is_directory(victim) {
                matches!(result, Err(BtrfsError::NotADirectory))
            } else if !is_directory(index) && is_directory(victim) {
                matches!(result, Err(BtrfsError::IsADirectory))
            } else {
                is_directory(victim)
                    && !self.model.directory(victim).is_empty()
                    && matches!(result, Err(BtrfsError::DirectoryNotEmpty))
            };
            if expected {
                return Ok(());
            }
        }
        result?;
        let (old, old_name) = from.rsplit_once('/').expect("a path");
        let old = self.index_of(old);
        self.model.directory_mut(old).remove(old_name);
        self.model.objects[old].modified = now;
        self.model.link(parent, &name, index, now);
        Ok(())
    }

    fn link(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let Some((from, index)) = self.pick(|content| !matches!(content, Content::Directory(_)))
        else {
            return Ok(());
        };
        let (directory, parent, name) = self.pick_name();
        let result = self
            .volume
            .create_link(&from, format!("{directory}/{name}"), now);
        if self.model.directory(parent).contains_key(&name) {
            assert!(matches!(result, Err(BtrfsError::AlreadyExists)));
            return Ok(());
        }
        result?;
        self.model.link(parent, &name, index, now);
        Ok(())
    }

    fn attributes(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        let (path, index) = self.pick(|_| true).expect("the root directory");
        let change = BtrfsAttributeChange {
            mode: Some(0o100_000 | u32::try_from(self.random.below(0o10000)).unwrap()),
            uid: Some(u32::try_from(self.random.below(9)).unwrap()),
            modified: Some(time(self.now + 1000)),
            ..BtrfsAttributeChange::default()
        };
        let handle = self.volume.open(&path).expect("open");
        self.volume.set_attributes(&handle, &change, now)?;
        let object = &mut self.model.objects[index];
        object.mode = change.mode.expect("set") & 0o7777;
        object.owner.0 = change.uid.expect("set");
        object.modified = change.modified.expect("set");
        Ok(())
    }

    fn extended_attributes(&mut self, now: BtrfsTimestamp) -> Result<(), BtrfsError> {
        // Linux permits the names `user.*` only for files and directories.
        let (path, index) = self
            .pick(|content| !matches!(content, Content::Link(_)))
            .expect("the root directory");
        let name = format!("user.{}", self.random.below(6));
        let handle = self.volume.open(&path).expect("open");
        let attributes = self.model.objects[index].attributes.clone();
        assert_eq!(
            self.volume.xattr(&handle, &name)?,
            attributes.get(&name).cloned()
        );
        if self.random.below(3) == 0 {
            let result = self.volume.set_xattr(&handle, &name, None, now);
            if !attributes.contains_key(&name) {
                assert!(matches!(result, Err(BtrfsError::NotFound)));
                return Ok(());
            }
            result?;
            self.model.objects[index].attributes.remove(&name);
        } else {
            let length = self.random.below(900);
            let value = pattern(7, length);
            self.volume.set_xattr(&handle, &name, Some(&value), now)?;
            self.model.objects[index].attributes.insert(name, value);
        }
        let found = self.volume.xattrs(&handle)?;
        assert_eq!(found.len(), self.model.objects[index].attributes.len());
        Ok(())
    }

    fn read(&mut self) -> Result<(), BtrfsError> {
        let Some((handle, index)) = self.pick_open() else {
            return Ok(());
        };
        let offset = self.random.below(self.largest);
        let mut found = vec![0xEE; self.length()];
        let count = self.volume.read(&handle, offset as u64, &mut found)?;
        let data = self.model.data(index);
        let expected = data.get(offset..).unwrap_or_default();
        let expected = &expected[..expected.len().min(found.len())];
        assert_eq!(count, expected.len());
        assert!(found[..count] == *expected, "a read at {offset}");
        assert_eq!(self.volume.inode(&handle)?.size(), data.len() as u64);
        Ok(())
    }

    /// Reads the files that are open, and then closes them.
    pub(super) fn close(&mut self) -> BtrfsTimestamp {
        for (handle, index) in core::mem::take(&mut self.open) {
            let data = self.model.data(index);
            let mut found = vec![0; data.len() + 1];
            let count = self.volume.read(&handle, 0, &mut found).expect("read");
            assert!(found[..count] == **data, "an open file");
        }
        time(self.now)
    }
}
