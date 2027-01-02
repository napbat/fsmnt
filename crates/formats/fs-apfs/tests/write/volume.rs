//! Random changes, compared with a model.

use std::collections::BTreeMap;

use fs_apfs::{ApfsError, ApfsHandle, ApfsNewKind, ApfsWriter};
use fsmnt_testkit::{Random, SharedImage};

use crate::check::{Contents, Object, check, contents, snapshots};
use crate::support::{
    FILLED, LARGE, NEW, SENSITIVE, SMALL, TIME, bytes, container, empty, open, pattern,
};

type Attributes = BTreeMap<String, Vec<u8>>;

/// What the volume must have. Several paths can have the same object.
#[derive(Default)]
struct Model {
    folds_case: bool,
    /// By the folded path: the path as the volume stores it, and the object.
    paths: BTreeMap<String, (String, usize)>,
    objects: Vec<(Object, Attributes)>,
    handles: Vec<(ApfsHandle, usize)>,
    /// What the volume had before. It does not change.
    others: Contents,
}

const NAMES: [&str; 14] = [
    "stra\u{df}e",
    "STRASSE",
    "a",
    "B",
    "b",
    "a name that is longer than the others, so that a node has less of them",
    "\u{e9}",
    "e\u{301}",
    "\u{c9}",
    "\u{65e5}\u{672c}",
    "x.txt",
    "X.TXT",
    "\u{1f600}",
    "with space ",
];

/// Returns `None` if the container is full.
fn fits<T>(result: Result<T, ApfsError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(ApfsError::NoSpace) => None,
        Err(error) => panic!("{error:?}"),
    }
}

impl Model {
    fn fold(&self, path: &str) -> String {
        let path = path
            .replace("e\u{301}", "\u{e9}")
            .replace("E\u{301}", "\u{c9}");
        if self.folds_case {
            path.to_lowercase().replace('\u{df}', "ss")
        } else {
            path
        }
    }

    fn pick(&self, random: &mut Random, wanted: impl Fn(&Object) -> bool) -> Option<String> {
        let paths = self.paths.values();
        let paths: Vec<_> = paths
            .filter(|(_, id)| wanted(&self.objects[*id].0))
            .collect();
        (!paths.is_empty()).then(|| paths[random.below(paths.len())].0.clone())
    }

    fn new_path(&self, random: &mut Random) -> String {
        let parent = match random.below(3) {
            0 => None,
            _ => self.pick(random, |object| *object == Object::Directory),
        };
        let number = match random.below(3) {
            0 => String::new(),
            _ => random.below(40).to_string(),
        };
        let name = NAMES[random.below(NAMES.len())];
        format!("{}/{name}{number}", parent.unwrap_or_default())
    }

    fn id(&self, path: &str) -> Option<usize> {
        self.paths.get(&self.fold(path)).map(|(_, id)| *id)
    }

    fn add(&mut self, path: &str, object: Object) -> usize {
        self.objects.push((object, Attributes::new()));
        let id = self.objects.len() - 1;
        self.paths.insert(self.fold(path), (path.to_owned(), id));
        id
    }

    fn has_entries(&self, path: &str) -> bool {
        let below = self.fold(path) + "/";
        self.paths.keys().any(|path| path.starts_with(&below))
    }

    fn expected(&self) -> Contents {
        let paths = self.paths.values();
        paths
            .map(|(path, id)| (path.clone(), self.objects[*id].clone()))
            .chain(self.others.clone())
            .collect()
    }

    fn content(&mut self, id: usize) -> &mut Vec<u8> {
        match &mut self.objects[id].0 {
            Object::File(content) => content,
            other => panic!("{other:?}"),
        }
    }

    fn step(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        match random.below(16) {
            0 | 1 => self.create(volume, random, time),
            2..=6 => self.write(volume, random, time),
            7 => self.cut(volume, random, time),
            8 | 9 => self.remove(volume, random, time),
            10 | 11 => self.rename(volume, random, time),
            12 => self.link(volume, random, time),
            13 | 14 => self.set_attribute(volume, random, time),
            _ => self.read(volume, random),
        }
    }

    fn create(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let path = self.new_path(random);
        let exists = self.id(&path).is_some();
        let mut new = NEW;
        new.time = time;
        let (object, result) = match random.below(5) {
            0 | 1 => (
                Object::Directory,
                volume.create(&path, ApfsNewKind::Directory, &new),
            ),
            2 => {
                let target = "t".repeat(1 + random.below(900));
                let kind = ApfsNewKind::SymbolicLink(target.as_bytes());
                let result = volume.create(&path, kind, &new);
                (Object::Link(target), result)
            }
            _ => {
                let result = volume.create_file(&path, &new);
                let result = result.map(|handle| {
                    let id = self.objects.len();
                    self.handles.push((handle, id));
                });
                (Object::File(Vec::new()), result)
            }
        };
        match result {
            Ok(()) => {
                assert!(
                    !exists,
                    "{path} {:?} {}",
                    self.paths.get(&self.fold(&path)),
                    self.folds_case
                );
                self.add(&path, object);
            }
            Err(ApfsError::AlreadyExists) => assert!(exists, "{path}"),
            Err(ApfsError::NoSpace) => {}
            Err(error) => panic!("create {path}: {error:?}"),
        }
    }

    fn handle(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random) -> Option<usize> {
        if self.handles.len() > 6 {
            self.handles.swap_remove(random.below(self.handles.len()));
        }
        if self.handles.is_empty() || random.below(3) == 0 {
            let path = self.pick(random, |object| matches!(object, Object::File(_)))?;
            let handle = volume.open(&path).expect("open");
            let id = self.id(&path).expect("a file");
            self.handles.push((handle, id));
        }
        Some(random.below(self.handles.len()))
    }

    fn write(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(index) = self.handle(volume, random) else {
            return;
        };
        let (handle, id) = self.handles[index].clone();
        let content = self.content(id);
        let offset = random.below(content.len() + 20_000);
        let longest = [10, 5000, 60_000][random.below(3)];
        let data = pattern(random.next().to_be_bytes()[0], 1 + random.below(longest));
        match volume.write(&handle, offset as u64, &data, time) {
            Ok(count) => {
                let end = offset + count;
                content.resize(content.len().max(end), 0);
                content[offset..end].copy_from_slice(&data[..count]);
            }
            Err(ApfsError::NoSpace) => {}
            Err(error) => panic!("write: {error:?}"),
        }
    }

    fn cut(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(index) = self.handle(volume, random) else {
            return;
        };
        let (handle, id) = self.handles[index].clone();
        let content = self.content(id);
        let size = random.below(content.len() * 5 / 4 + 1000);
        if fits(volume.set_size(&handle, size as u64, time)).is_some() {
            content.resize(size, 0);
        }
    }

    fn read(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random) {
        let Some(index) = self.handle(volume, random) else {
            return;
        };
        let (handle, id) = self.handles[index].clone();
        let content = self.content(id);
        assert_eq!(volume.size(&handle).expect("size"), content.len() as u64);
        let offset = random.below(content.len() + 1);
        let mut buffer = vec![1; random.below(50_000)];
        let count = volume
            .read(&handle, offset as u64, &mut buffer)
            .expect("read");
        let wanted = &content[offset..];
        assert!(buffer[..count] == wanted[..wanted.len().min(buffer.len())]);
    }

    fn remove(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(path) = self.pick(random, |_| true) else {
            return;
        };
        let id = self.id(&path).expect("an object");
        if self.objects[id].0 == Object::Directory {
            let result = volume.remove_directory(&path, time);
            if self.has_entries(&path) {
                assert!(matches!(result, Err(ApfsError::NotEmpty)), "{result:?}");
                return;
            }
            result.expect("remove a directory");
        } else {
            volume.remove_file(&path, time).expect("remove a file");
        }
        self.paths.remove(&self.fold(&path));
    }

    fn rename(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(from) = self.pick(random, |_| true) else {
            return;
        };
        let to = match random.below(4) {
            0 => self.pick(random, |_| true).expect("a path"),
            1 => from.to_uppercase(),
            _ => self.new_path(random),
        };
        let replace = random.below(2) == 0;
        let result = volume.rename(&from, &to, replace, time);

        if matches!(result, Err(ApfsError::NoSpace)) {
            return;
        }

        let (old, new) = (self.fold(&from), self.fold(&to));
        let source = self.paths[&old].1;
        let is_directory = self.objects[source].0 == Object::Directory;
        let parent = new.rsplit_once('/').expect("a path").0;
        let has_parent = parent.is_empty()
            || self
                .paths
                .get(parent)
                .is_some_and(|(_, id)| self.objects[*id].0 == Object::Directory);
        let is_below = is_directory && new.starts_with(&(old.clone() + "/"));
        let target = self.paths.get(&new).map(|(_, id)| *id);
        let is_refused = !has_parent
            || is_below
            || target.is_some_and(|id| {
                let other = self.objects[id].0 == Object::Directory;
                id != source
                    && (!replace || other != is_directory || other && self.has_entries(&to))
            });
        assert_eq!(result.is_err(), is_refused, "{from} {to} {result:?}");
        if is_refused || target == Some(source) && new != old {
            return;
        }
        let parent = match parent {
            "" => "",
            parent => &self.paths[parent].0,
        };
        let name = to.rsplit_once('/').expect("a path").1;
        let to = format!("{parent}/{name}");
        let moved: Vec<_> = self
            .paths
            .keys()
            .filter(|path| **path == old || path.starts_with(&(old.clone() + "/")))
            .cloned()
            .collect();
        self.paths.remove(&new).filter(|_| new != old);
        let moved: Vec<_> = moved
            .into_iter()
            .filter_map(|path| {
                self.paths
                    .remove(&path)
                    .or_else(|| (path == old).then(|| (from.clone(), source)))
            })
            .collect();
        for (path, id) in moved {
            let path = format!("{to}{}", &path[from.len()..]);
            self.paths.insert(self.fold(&path), (path, id));
        }
    }

    fn link(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(from) = self.pick(random, |object| *object != Object::Directory) else {
            return;
        };
        let to = self.new_path(random);
        let result = volume.create_link(from.as_str(), &to, time);
        if self.id(&to).is_some() {
            assert!(matches!(result, Err(ApfsError::AlreadyExists)));
            return;
        }
        if fits(result).is_none() {
            return;
        }
        let id = self.id(&from).expect("an object");
        self.paths.insert(self.fold(&to), (to, id));
    }

    fn set_attribute(&mut self, volume: &ApfsWriter<SharedImage>, random: &mut Random, time: u64) {
        let Some(path) = self.pick(random, |_| true) else {
            return;
        };
        let name = ["one", "com.apple.ResourceFork", "user.two", "user.Two"][random.below(4)];
        let longest = [20, 3804][random.below(2)];
        let value = (random.below(4) > 0)
            .then(|| pattern(random.next().to_be_bytes()[0], random.below(longest)));
        let result = volume.set_attribute(path.as_str(), name, value.as_deref(), |_| true, time);
        let Some(existed) = fits(result) else {
            return;
        };
        let id = self.id(&path).expect("an object");
        let attributes = &mut self.objects[id].1;
        let before = match value {
            Some(value) => attributes.insert(name.to_owned(), value),
            None => attributes.remove(name),
        };
        assert_eq!(existed, before.is_some());
    }
}

/// Runs random changes. `inspect` gets the image after each checkpoint.
pub(crate) fn random_changes(name: &str, seed: u64, steps: usize, mut inspect: impl FnMut(&[u8])) {
    let start = container(name).expect("Git has this image");
    let image = SharedImage::new(start.clone());
    let mut random = Random::new(seed);
    let mut model = Model {
        folds_case: !name.ends_with("-sensitive"),
        ..Model::default()
    };
    for (path, object) in contents(&start) {
        if path.starts_with("/adopt") {
            model.objects.push(object);
            let id = model.objects.len() - 1;
            model.paths.insert(model.fold(&path), (path, id));
        } else {
            model.others.insert(path, object);
        }
    }
    let snapshots = snapshots(&start);
    let mut volume = open(&image);
    for step in 0..steps {
        let time = TIME + step as u64;
        model.step(&volume, &mut random, time);
        if random.below(40) == 0 {
            volume.flush().expect("flush");
            let bytes = bytes(&image);
            assert!(check(&bytes) == model.expected(), "{name} {seed} {step}");
            inspect(&bytes);
        }
        if random.below(150) == 0 {
            model.handles.clear();
            volume.finish().expect("finish");
            volume = open(&image);
        }
    }
    model.handles.clear();
    volume.finish().expect("finish");
    let bytes = bytes(&image);
    assert!(check(&bytes) == model.expected(), "{name} {seed}");
    assert!(self::snapshots(&bytes) == snapshots, "{name} {seed}");
    inspect(&bytes);
}

#[test]
fn random_changes_match_the_model() {
    for seed in 0..6 {
        random_changes(SMALL, seed, 600, |_| {});
        random_changes(SENSITIVE, seed, 600, |_| {});
        for name in FILLED {
            random_changes(name, seed, 300, |_| {});
        }
    }
}

#[test]
fn the_checker_accepts_containers_of_other_programs() {
    for name in [SMALL, SENSITIVE, LARGE] {
        assert!(check(&empty(name)).is_empty());
    }
    for name in FILLED {
        assert!(!check(&empty(name)).is_empty());
    }
    for name in ["linux-case-sensitive", "linux-case-insensitive"] {
        if let Some(image) = container(name) {
            assert!(!contents(&image).is_empty());
            check(&image);
        }
    }
}
