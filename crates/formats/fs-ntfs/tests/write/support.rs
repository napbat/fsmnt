//! Test volumes, and functions that read them.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;

use fs_ntfs::indexes::NtfsFileNameIndex;
use fs_ntfs::io::ReadCursor;
use fs_ntfs::{Ntfs, NtfsFile, NtfsTime, NtfsWriter, Result};
use fsmnt_parser_core::io::{ReadAt, WriteAt};
use fsmnt_testkit::{SharedImage, checked_locks};

/// 2024-05-06 07:08:10 UTC.
pub(crate) const TIME: u64 = 133_594_672_900_000_000;

pub(crate) fn time(seconds: u64) -> NtfsTime {
    NtfsTime::from(TIME + seconds * 10_000_000)
}

/// The cluster sizes of the empty volumes in `testdata`, which mkntfs made.
pub(crate) const CLUSTER_SIZES: [usize; 3] = [512, 4096, 65536];

/// Returns an empty volume.
pub(crate) fn empty(cluster_size: usize) -> Vec<u8> {
    let path = format!("testdata/empty-{cluster_size}.gz");
    let packed = fsmnt_testkit::read_required_fixture(env!("CARGO_MANIFEST_DIR"), path, "");
    let mut image = Vec::new();
    flate2::read::GzDecoder::new(packed.as_slice())
        .read_to_end(&mut image)
        .expect("a gzip file");
    image
}

/// A writer with its source.
pub(crate) struct Open<S = SharedImage> {
    pub(crate) writer: NtfsWriter,
    pub(crate) source: S,
}

impl Open {
    pub(crate) fn empty(cluster_size: usize) -> Self {
        Self::new(SharedImage::new(empty(cluster_size)))
    }

    pub(crate) fn image(&self) -> Vec<u8> {
        bytes(&self.source)
    }

    /// Ends the changes, and checks the volume.
    pub(crate) fn close(self) -> Vec<u8> {
        self.writer.finish(&mut self.fs()).expect("finish");
        let image = self.image();
        fsmnt_testkit::ntfs::check(&image);
        image
    }
}

impl<S: WriteAt> Open<S> {
    pub(crate) fn new(source: S) -> Self {
        let writer = NtfsWriter::new(&mut ReadCursor::new(&source), checked_locks())
            .expect("open the volume");
        Self { writer, source }
    }

    pub(crate) fn fs(&self) -> ReadCursor<'_, S> {
        ReadCursor::new(&self.source)
    }

    pub(crate) fn create(&self, path: &str, content: &[u8]) -> fs_ntfs::NtfsHandle {
        let fs = &mut self.fs();
        let file = self
            .writer
            .create_file(fs, path, time(1))
            .expect("create a file");
        let count = self
            .writer
            .write(fs, &file, 0, content, time(2))
            .expect("write");
        assert_eq!(count, content.len());
        file
    }

    pub(crate) fn content(&self, handle: &fs_ntfs::NtfsHandle) -> Vec<u8> {
        let size = self.writer.size(handle).expect("size");
        let mut content = vec![0xEE; usize::try_from(size).expect("a small file") + 1];
        let count = self
            .writer
            .read(&mut self.fs(), handle, 0, &mut content)
            .expect("read");
        assert_eq!(count + 1, content.len());
        content.truncate(count);
        content
    }
}

pub(crate) fn bytes(source: &impl ReadAt) -> Vec<u8> {
    let size = usize::try_from(source.size().expect("size")).expect("a small image");
    let mut image = vec![0; size];
    source.read_exact_at(0, &mut image).expect("read the image");
    image
}

/// Bytes that differ from zeros and from the bytes of another seed.
pub(crate) fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (1..=251_u8)
        .cycle()
        .map(|byte| byte ^ seed.wrapping_mul(31))
        .take(length)
        .collect()
}

/// What the library reads from a volume.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Contents {
    /// The content of each stream, by its path.
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) directories: BTreeSet<String>,
}

pub(crate) fn contents(image: &[u8]) -> Contents {
    let fs = &mut ReadCursor::new(image);
    let mut ntfs = Ntfs::new(fs).expect("open");
    ntfs.read_upcase_table(fs).expect("the table");
    let mut result = Contents::default();
    let root = ntfs.root_directory(fs).expect("the root");
    walk(&ntfs, fs, &root, "", &mut result).expect("read the volume");
    result
}

fn walk(
    ntfs: &Ntfs,
    fs: &mut ReadCursor<'_, [u8]>,
    directory: &NtfsFile<'_>,
    path: &str,
    result: &mut Contents,
) -> Result<()> {
    let index = directory.directory_index(fs)?;
    let mut entries = index.entries();
    while let Some(entry) = entries.next(fs) {
        let entry = entry?;
        let key = entry.key_ref().expect("a name")?;
        if entry.file_reference().file_record_number() < 24
            || key.namespace() == fs_ntfs::NtfsFileNamespace::Dos
        {
            continue;
        }
        let path = format!("{path}/{}", key.try_name()?);
        let file = entry.to_file(ntfs, fs)?;
        if file.is_directory() {
            walk(ntfs, fs, &file, &path, result)?;
            result.directories.insert(path.clone());
        }
        let mut attributes = file.attributes();
        while let Some(item) = attributes.next(fs) {
            let item = item?;
            let attribute = item.to_attribute()?;
            if attribute.ty()? != fs_ntfs::NtfsAttributeType::Data {
                continue;
            }
            let name = attribute.name()?.to_string_lossy();
            let value = attribute.value(fs)?.into_owned(fs)?;
            let mut content = vec![0; usize::try_from(value.len()).expect("a small file")];
            assert_eq!(value.read_at(fs, 0, &mut content)?, content.len());
            let path = if name.is_empty() {
                path.clone()
            } else {
                format!("{path}:{name}")
            };
            result.files.insert(path, content);
        }
    }
    Ok(())
}

/// Returns the entry of a path in the reader.
pub(crate) fn with_file<R>(
    image: &[u8],
    path: &str,
    read: impl FnOnce(&NtfsFile<'_>, &mut ReadCursor<'_, [u8]>) -> R,
) -> R {
    let fs = &mut ReadCursor::new(image);
    let mut ntfs = Ntfs::new(fs).expect("open");
    ntfs.read_upcase_table(fs).expect("the table");
    let mut file = ntfs.root_directory(fs).expect("the root");
    for name in path.split('/').filter(|name| !name.is_empty()) {
        let index = file.directory_index(fs).expect("a directory");
        let mut finder = index.finder();
        let entry = NtfsFileNameIndex::find_case_insensitive(&mut finder, &ntfs, fs, name);
        let next = entry
            .expect("the name")
            .expect("an entry")
            .to_file(&ntfs, fs);
        file = next.expect("the file");
    }
    read(&file, fs)
}
