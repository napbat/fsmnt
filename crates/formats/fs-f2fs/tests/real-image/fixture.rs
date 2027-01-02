//! The images and the lists of their files.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use fs_f2fs::{F2fs, F2fsError, F2fsFileType, F2fsView, FscryptKeyDescriptor, FscryptMasterKey};

/// What the kernel showed for a file.
#[derive(Debug)]
pub(crate) struct Expected {
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) links: u32,
    pub(crate) size: u64,
    /// In units of 512 bytes.
    pub(crate) blocks: u64,
    pub(crate) inode: u32,
    pub(crate) device: u64,
    /// The times of the last access, change of the content and change of the inode.
    pub(crate) times: [i64; 3],
    pub(crate) birth: i64,
    pub(crate) project: u32,
    /// The SHA-256 of a file, or the target of a link.
    pub(crate) content: Option<Vec<u8>>,
    pub(crate) attributes: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// The files by path. The root is `-`.
pub(crate) type Manifest = BTreeMap<Vec<u8>, Expected>;

fn path(name: &str) -> PathBuf {
    fsmnt_testkit::fixture_path(env!("CARGO_MANIFEST_DIR"), format!("testdata/{name}"))
}

fn unpack(name: &str) -> Option<Vec<u8>> {
    let data = fsmnt_testkit::read_optional_fixture(
        env!("CARGO_MANIFEST_DIR"),
        format!("testdata/{name}.zst"),
    )?;
    let mut decoder = zstd::stream::read::Decoder::new(data.as_slice()).expect("a zstd file");
    decoder
        .window_log_max(27)
        .expect("the window of the script");
    let mut output = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut output).expect("unpack the fixture");
    Some(output)
}

/// Returns the bytes of an image, or `None` if Git does not track it and nobody made
/// it.
pub(crate) fn image(name: &str) -> Option<Vec<u8>> {
    let plain = path(&format!("{name}.img"));
    if plain.exists() {
        return Some(std::fs::read(plain).expect("read the image"));
    }
    unpack(&format!("{name}.img"))
}

/// Returns the image with each kind of file, which Git tracks.
pub(crate) fn features() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image("features").expect("Git tracks this fixture"))
}

/// Returns the image with files that only `fsync` wrote, which Git tracks.
pub(crate) fn unclean() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| image("unclean").expect("Git tracks this fixture"))
}

fn bytes(text: &str) -> Vec<u8> {
    let digits = text.as_bytes().as_chunks::<2>().0.iter();
    let digits = digits.map(|pair| std::str::from_utf8(pair).expect("hexadecimal digits"));
    let digits = digits.map(|pair| u8::from_str_radix(pair, 16).expect("hexadecimal digits"));
    digits.collect()
}

pub(crate) fn manifest(name: &str) -> Manifest {
    let text = unpack(&format!("{name}.tsv")).expect("an image has a manifest");
    let text = String::from_utf8(text).expect("ASCII");
    let parse = |line: &str| {
        let fields: Vec<_> = line.split('\t').collect();
        let number = |index: usize| fields[index].parse::<i64>().expect("a number");
        let unsigned = |index: usize| u64::try_from(number(index)).expect("not negative");
        let small = |index: usize| u32::try_from(number(index)).expect("32 bits");
        let optional = |index: usize| (fields[index] != "-").then(|| fields[index]);
        let attributes = optional(15).map(|list| {
            let pairs = list
                .split(',')
                .map(|pair| pair.split_once('=').expect("a pair"));
            pairs
                .map(|(name, value)| (bytes(name), bytes(value)))
                .collect()
        });
        let expected = Expected {
            mode: u16::from_str_radix(fields[1], 8).expect("a mode"),
            uid: small(2),
            gid: small(3),
            links: small(4),
            size: unsigned(5),
            blocks: unsigned(6),
            inode: small(7),
            device: unsigned(8),
            times: [9, 10, 11].map(number),
            birth: number(12),
            project: small(13),
            content: optional(14).map(bytes),
            attributes: attributes.unwrap_or_default(),
        };
        (bytes(fields[0]), expected)
    };
    text.lines().map(parse).collect()
}

/// Opens an image with the keys of `guest.py`.
pub(crate) fn open(image: &[u8]) -> F2fs<&[u8]> {
    let mut volume = F2fs::new(image).expect("open the image");
    add_keys(&mut volume);
    volume
}

pub(crate) fn add_keys<R>(volume: &mut F2fs<R>) {
    let key: [u8; 64] = std::array::from_fn(|index| u8::try_from(index).expect("below 64"));
    let key = || FscryptMasterKey::from_bytes(&key).expect("a valid key");
    let descriptor = FscryptKeyDescriptor([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
    volume
        .add_fscrypt_v1_key(descriptor, key())
        .expect("memory");
    volume.add_fscrypt_v2_key(key()).expect("memory");
}

pub(crate) fn from_parts(parts: Vec<Option<Vec<u8>>>) -> Result<F2fs<Vec<u8>>, F2fsError> {
    F2fs::from_devices(parts, F2fsView::Recovered)
}

/// Returns the path and the inode number of each file, with the root first.
pub(crate) fn walk<R: fs_f2fs::io::ReadAt>(volume: &F2fs<R>) -> Vec<(Vec<u8>, u32)> {
    let mut files = vec![(b".".to_vec(), fs_f2fs::F2FS_ROOT_INODE)];
    let mut pending = vec![(Vec::new(), fs_f2fs::F2FS_ROOT_INODE)];
    while let Some((path, directory)) = pending.pop() {
        for entry in volume.read_dir(directory).expect("list a directory") {
            let mut path: Vec<u8> = path.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(entry.name());
            if entry.file_type() == F2fsFileType::Directory {
                pending.push((path.clone(), entry.inode()));
            }
            files.push((path, entry.inode()));
        }
    }
    files
}
