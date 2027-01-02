//! A stop after each write of an operation.

use std::collections::BTreeMap;

use fsmnt_testkit::Cursor;

use super::model::{Content, Model};
use crate::io::{self, Read, Seek, SeekFrom, Write};

/// A source that records each write, and can fail one of them.
pub(super) struct Recorder {
    pub(super) inner: Cursor<Vec<u8>>,
    pub(super) writes: Vec<(u64, Vec<u8>)>,
    /// The number of writes before each flush.
    pub(super) flushes: Vec<usize>,
    pub(super) fail_at: Option<usize>,
}

impl Recorder {
    pub(super) fn new(image: Vec<u8>) -> Self {
        Self {
            inner: Cursor::new(image),
            writes: Vec::new(),
            flushes: Vec::new(),
            fail_at: None,
        }
    }
}

impl Read for Recorder {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Seek for Recorder {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.inner.seek(position)
    }
}

impl Write for Recorder {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.fail_at == Some(self.writes.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.writes.push((self.inner.position(), data.to_vec()));
        self.inner.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes.push(self.writes.len());
        Ok(())
    }
}

/// Puts a write on an image.
pub(super) fn put(image: &mut [u8], (offset, data): &(u64, Vec<u8>)) {
    let start = usize::try_from(*offset).unwrap();
    image[start..start + data.len()].copy_from_slice(data);
}

/// Returns why `found` is not the state `before` or `after` an operation.
///
/// Data that replaces old data goes to the same place. So a file of the old
/// state can have bytes of the new one.
pub(super) fn torn(before: &Model, after: &Model, found: &Model) -> Option<String> {
    after.difference(found)?;
    let mut old = before.clone();
    let found_paths: BTreeMap<String, usize> = found.paths().into_iter().collect();
    let after_paths: BTreeMap<String, usize> = after.paths().into_iter().collect();
    for (path, index) in before.paths() {
        let (Some(&a), Some(&f)) = (after_paths.get(&path), found_paths.get(&path)) else {
            continue;
        };
        if let (Content::File(old), Content::File(new), Content::File(found)) = (
            &mut old.objects[index].content,
            &after.objects[a].content,
            &found.objects[f].content,
        ) && old.len() == found.len()
        {
            for (index, byte) in old.iter_mut().enumerate() {
                if new.get(index) == Some(&found[index]) {
                    *byte = found[index];
                }
            }
        }
    }
    old.difference(found)
}
