//! Random operations on a volume and on a model of it in memory.

use std::collections::BTreeMap;

use fs_ntfs::{NtfsEaChange, NtfsEaCondition, NtfsError, NtfsHandle};
use fsmnt_parser_core::io::WriteAt;
use fsmnt_testkit::Random;

use crate::support::{Contents, Open, pattern, time};

/// The largest size of a file in the model.
const MAX_SIZE: usize = 400_000;

#[derive(Clone, Debug)]
struct Entry {
    file: u32,
    is_directory: bool,
}

struct Handle {
    opened: NtfsHandle,
    file: u32,
    stream: String,
}

/// What the volume must have.
pub(crate) struct Model {
    /// The directory that holds all files of the model.
    top: String,
    entries: BTreeMap<String, Entry>,
    /// The streams of each file, also of a removed one that is open.
    streams: BTreeMap<(u32, String), Vec<u8>>,
    handles: Vec<Handle>,
    next: u32,
    clock: u64,
    max_files: usize,
}

fn is_expected(error: &NtfsError) -> bool {
    matches!(error, NtfsError::DiskFull)
}

impl Model {
    /// Starts with an empty directory `root`.
    pub(crate) fn new<S: WriteAt>(open: &Open<S>, root: &str, max_files: usize) -> Self {
        open.writer
            .create_directory(&mut open.fs(), root, time(0))
            .expect("create the root of the model");
        Self {
            top: format!("/{root}"),
            entries: BTreeMap::new(),
            streams: BTreeMap::new(),
            handles: Vec::new(),
            next: 0,
            clock: 0,
            max_files,
        }
    }

    fn pick(&self, random: &mut Random, is_directory: Option<bool>) -> Option<String> {
        let fits = |entry: &Entry| is_directory.is_none_or(|wanted| entry.is_directory == wanted);
        let paths: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, entry)| fits(entry))
            .map(|(path, _)| path)
            .collect();
        (!paths.is_empty()).then(|| paths[random.below(paths.len())].clone())
    }

    /// Returns a path that can exist, in a directory that exists.
    fn place(&self, random: &mut Random) -> String {
        let directory = match random.below(3) {
            0 => self.top.clone(),
            _ => self
                .pick(random, Some(true))
                .unwrap_or_else(|| self.top.clone()),
        };
        let number = random.below(self.max_files);
        let length = [0, 0, 5, 30, 200][random.below(5)];
        format!(
            "{directory}/n{number}{}",
            "\u{e4}".repeat(length * (number % 2))
        )
    }

    fn is_empty(&self, path: &str) -> bool {
        let prefix = format!("{path}/");
        !self.entries.keys().any(|other| other.starts_with(&prefix))
    }

    fn add(&mut self, path: String, is_directory: bool) -> u32 {
        let file = self.next;
        self.next += 1;
        self.entries.insert(path, Entry { file, is_directory });
        if !is_directory {
            self.streams.insert((file, String::new()), Vec::new());
        }
        file
    }

    /// Forgets the streams that no name and no handle has.
    fn clean(&mut self) {
        let (entries, handles) = (&self.entries, &self.handles);
        self.streams.retain(|(file, stream), _| {
            entries.values().any(|entry| entry.file == *file)
                || handles
                    .iter()
                    .any(|open| open.file == *file && open.stream == *stream)
        });
    }

    fn keep(&mut self, handle: NtfsHandle, file: u32, stream: String, random: &mut Random) {
        if self.handles.len() >= 6 {
            let index = random.below(self.handles.len());
            self.handles.swap_remove(index);
        }
        self.handles.push(Handle {
            opened: handle,
            file,
            stream,
        });
    }

    /// Runs one operation, and compares its result with the one of the model.
    pub(crate) fn step<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        self.clock += 1;
        let now = time(self.clock);
        let writer = &open.writer;
        let fs = &mut open.fs();
        match random.below(26) {
            0..4 => {
                let path = self.place(random);
                match writer.create_file(fs, &path, now) {
                    Ok(handle) => {
                        assert!(!self.entries.contains_key(&path), "{path} exists");
                        let file = self.add(path, false);
                        self.keep(handle, file, String::new(), random);
                    }
                    Err(NtfsError::AlreadyExists) => assert!(self.entries.contains_key(&path)),
                    Err(error) => assert!(is_expected(&error), "create: {error:?}"),
                }
            }
            4 => {
                let path = self.place(random);
                match writer.create_directory(fs, &path, now) {
                    Ok(()) => {
                        assert!(!self.entries.contains_key(&path));
                        self.add(path, true);
                    }
                    Err(NtfsError::AlreadyExists) => assert!(self.entries.contains_key(&path)),
                    Err(error) => assert!(is_expected(&error), "create: {error:?}"),
                }
            }
            5..12 => self.write(open, random),
            12..14 => self.resize(open, random),
            14 => self.open(open, random),
            15 => {
                let Some(path) = self.pick(random, Some(false)) else {
                    return;
                };
                let new = self.place(random);
                match writer.create_hard_link(fs, &path, &new, now) {
                    Ok(()) => {
                        let entry = self.entries[&path].clone();
                        assert!(self.entries.insert(new, entry).is_none());
                    }
                    Err(NtfsError::AlreadyExists) => assert!(self.entries.contains_key(&new)),
                    Err(error) => assert!(is_expected(&error), "link: {error:?}"),
                }
            }
            16..19 => self.rename(open, random),
            19..21 => {
                let Some(path) = self.pick(random, None) else {
                    return;
                };
                let result = if self.entries[&path].is_directory {
                    writer.remove_directory(fs, &path, now)
                } else {
                    writer.remove_file(fs, &path, now)
                };
                match result {
                    Ok(()) => {
                        assert!(self.is_empty(&path));
                        self.entries.remove(&path);
                    }
                    Err(NtfsError::DirectoryNotEmpty) => assert!(!self.is_empty(&path)),
                    Err(error) => assert!(is_expected(&error), "remove: {error:?}"),
                }
            }
            21..23 => self.change_streams(open, random),
            23..25 => self.change_extra(open, random),
            _ => {
                let Some(path) = self.pick(random, None) else {
                    return;
                };
                let change = fs_ntfs::NtfsAttributeChange {
                    modified: Some(now),
                    ..Default::default()
                };
                if let Err(error) = writer.set_attributes(fs, &path, &change, now) {
                    assert!(is_expected(&error), "attributes: {error:?}");
                }
                if random.below(4) == 0
                    && let Err(error) = writer.flush(fs)
                {
                    assert!(is_expected(&error), "flush: {error:?}");
                }
            }
        }
        self.clean();
    }

    /// Changes the security descriptor or the extended attributes of a file. The checker
    /// reads them.
    fn change_extra<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        let (writer, fs) = (&open.writer, &mut open.fs());
        let Some(path) = self.pick(random, None) else {
            return;
        };
        let now = time(self.clock);
        let result = if random.below(3) == 0 {
            // `S-1-5-32-` and a number that only this file has.
            let mut descriptor = vec![1, 0, 0, 0x80, 20, 0, 0, 0];
            descriptor.extend([0; 12]);
            descriptor.extend([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0]);
            let user = u32::try_from(random.below(1000)).expect("a small number");
            descriptor.extend(user.to_le_bytes());
            writer.set_security_descriptor(fs, &path, &descriptor, now)
        } else {
            let length = [0, 30, 900, 9000][random.below(4)];
            let value = pattern(7, length);
            let names = [&b"ONE"[..], b"TWO", b"THREE"];
            let change = NtfsEaChange {
                name: names[random.below(3)],
                value: (random.below(3) > 0).then_some(&value),
                condition: NtfsEaCondition::Always,
            };
            let result = writer.change_extended_attributes(fs, &path, &[change], now);
            result.map(|is_changed| assert!(is_changed))
        };
        if let Err(error) = result {
            assert!(is_expected(&error), "extra: {error:?}");
        }
    }

    fn open<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        let (writer, fs) = (&open.writer, &mut open.fs());
        let Some(path) = self.pick(random, None) else {
            return;
        };
        let streams = writer.streams(fs, &path).expect("streams");
        let file = self.entries[&path].file;
        for stream in &streams {
            let content = &self.streams[&(file, stream.name.clone())];
            assert_eq!(content.len() as u64, stream.size);
        }
        let name = streams.first().map_or("", |stream| &stream.name);
        let Ok(handle) = writer.open_stream(fs, &path, name) else {
            assert!(self.entries[&path].is_directory);
            return;
        };
        if name.is_empty() && self.entries[&path].is_directory {
            return;
        }
        self.keep(handle, file, name.to_owned(), random);
    }

    fn write<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        if self.handles.is_empty() {
            return;
        }
        let file = &self.handles[random.below(self.handles.len())];
        let content = self.streams.get_mut(&(file.file, file.stream.clone()));
        let content = content.expect("an open file is in the model");
        let offset = match random.below(4) {
            0 => content.len(),
            1 => content.len() + random.below(50_000),
            _ => random.below(content.len() + 1),
        };
        let length = [10, 700, 5000, 70_000][random.below(4)];
        let length = (1 + random.below(length)).min(MAX_SIZE.saturating_sub(offset));
        if length == 0 {
            return;
        }
        let data = pattern(random.below(250).to_le_bytes()[0], length);
        let fs = &mut open.fs();
        if random.below(20) == 0 {
            match open.writer.set_sparse(fs, &file.opened, time(self.clock)) {
                Ok(()) => {}
                Err(error) => assert!(is_expected(&error), "sparse: {error:?}"),
            }
        }
        match open
            .writer
            .write(fs, &file.opened, offset as u64, &data, time(self.clock))
        {
            Ok(count) => {
                let end = offset + count;
                if content.len() < end {
                    content.resize(end, 0);
                }
                content[offset..end].copy_from_slice(&data[..count]);
            }
            Err(error) => assert!(is_expected(&error), "write: {error:?}"),
        }
        let found = open.content(&file.opened);
        let differs = found
            .iter()
            .zip(&*content)
            .position(|(found, byte)| found != byte);
        assert!(
            found.len() == content.len() && differs.is_none(),
            "step {}: a write of {length} bytes at {offset} gives {} bytes, which differ at \
             {differs:?}; the model has {}",
            self.clock,
            found.len(),
            content.len()
        );
    }

    fn resize<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        if self.handles.is_empty() {
            return;
        }
        let file = &self.handles[random.below(self.handles.len())];
        let content = self.streams.get_mut(&(file.file, file.stream.clone()));
        let content = content.expect("an open file is in the model");
        let size = match random.below(4) {
            0 => 0,
            1 => random.below(MAX_SIZE),
            _ => random.below(content.len() + 1),
        };
        match open
            .writer
            .set_size(&mut open.fs(), &file.opened, size as u64, time(self.clock))
        {
            Ok(()) => content.resize(size, 0),
            Err(error) => assert!(is_expected(&error), "resize: {error:?}"),
        }
        assert!(
            open.content(&file.opened) == *content,
            "the content differs after a cut"
        );
    }

    fn rename<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        let Some(from) = self.pick(random, None) else {
            return;
        };
        let to = self.place(random);
        let replace = random.below(3) > 0;
        let source = self.entries[&from].clone();
        let result = open
            .writer
            .rename(&mut open.fs(), &from, &to, replace, time(self.clock));
        let target = self.entries.get(&to).filter(|_| to != from).cloned();
        match result {
            Ok(()) if from == to => {}
            Ok(()) => {
                if let Some(target) = target {
                    assert!(replace && target.is_directory == source.is_directory);
                    assert!(self.is_empty(&to));
                }
                let prefix = format!("{from}/");
                let below: Vec<_> = self
                    .entries
                    .keys()
                    .filter(|path| path.starts_with(&prefix))
                    .cloned()
                    .collect();
                for path in below {
                    let entry = self.entries.remove(&path).expect("the path is there");
                    self.entries
                        .insert(format!("{to}/{}", &path[prefix.len()..]), entry);
                }
                self.entries.remove(&from);
                self.entries.insert(to, source);
            }
            Err(NtfsError::AlreadyExists) => assert!(target.is_some() && !replace),
            Err(NtfsError::DirectoryNotEmpty) => assert!(!self.is_empty(&to)),
            Err(NtfsError::IsADirectory) => assert!(target.is_some_and(|entry| entry.is_directory)),
            Err(NtfsError::NotADirectory { .. }) => assert!(source.is_directory),
            Err(NtfsError::MoveIntoItself) => assert!(to.starts_with(&format!("{from}/"))),
            Err(error) => assert!(is_expected(&error), "rename: {error:?}"),
        }
    }

    fn change_streams<S: WriteAt>(&mut self, open: &Open<S>, random: &mut Random) {
        let Some(path) = self.pick(random, None) else {
            return;
        };
        let file = self.entries[&path].file;
        let name = ["one", "two", "a longer name of a stream"][random.below(3)].to_owned();
        let key = (file, name.clone());
        let fs = &mut open.fs();
        if random.below(3) == 0 {
            match open
                .writer
                .remove_stream(fs, &path, &name, time(self.clock))
            {
                Ok(()) => {
                    // The handles keep their content under another file.
                    let content = self.streams.remove(&key).expect("the stream is there");
                    let detached = self.next;
                    self.next += 1;
                    for open in &mut self.handles {
                        if (open.file, &open.stream) == (file, &name) {
                            open.file = detached;
                        }
                    }
                    self.streams.insert((detached, name), content);
                }
                Err(NtfsError::NotFound) => assert!(!self.streams.contains_key(&key)),
                Err(error) => assert!(is_expected(&error), "remove a stream: {error:?}"),
            }
            return;
        }
        match open
            .writer
            .create_stream(fs, &path, &name, time(self.clock))
        {
            Ok(handle) => {
                assert!(self.streams.insert(key, Vec::new()).is_none());
                self.keep(handle, file, name, random);
            }
            Err(NtfsError::AlreadyExists) => assert!(self.streams.contains_key(&key)),
            Err(error) => assert!(is_expected(&error), "create a stream: {error:?}"),
        }
    }

    /// Closes all files, and adds what the reader must find.
    pub(crate) fn finish(mut self, result: &mut Contents) {
        self.handles.clear();
        result.directories.insert(self.top.clone());
        for (path, entry) in &self.entries {
            if entry.is_directory {
                result.directories.insert(path.clone());
            }
            for ((file, stream), content) in &self.streams {
                if *file == entry.file {
                    let path = match stream.as_str() {
                        "" => path.clone(),
                        stream => format!("{path}:{stream}"),
                    };
                    result.files.insert(path, content.clone());
                }
            }
        }
    }
}
