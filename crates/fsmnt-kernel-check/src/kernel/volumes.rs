//! Opens volumes and reads files, as the driver of a system does for a request.

use alloc::boxed::Box;

use fsmnt_device::{DetectedBootSector, ReadAt, detect_boot_sector_at};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::default_registry;
use fsmnt_parser_core::memory::try_box;
use fsmnt_vfs::{FsEntry, FsErrorKind, FsResult, OpenedFile, OpenedTarget, TargetFilesystem};
use sha2::{Digest, Sha512};

use super::{HEAP, console, stack};

/// The most stack that an operation may use. A thread of the Windows kernel has
/// 24 KiB, and one of Linux has 16 KiB, for all layers together.
const STACK_LIMIT: usize = 12 * 1024;

static EXT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../formats/fs-ext/testdata/ext4-fscrypt.img"
));
static EXFAT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../formats/fs-exfat/testdata/testfs1"
));

/// A file in a directory of an image.
struct Case {
    image: &'static [u8],
    format: DetectedBootSector,
    /// The text whose hash is the master key of the file.
    key: Option<&'static str>,
    directory: &'static str,
    name: &'static str,
    path: &'static str,
    content: &'static [u8],
}

const CASES: [Case; 4] = [
    Case {
        image: EXFAT,
        format: DetectedBootSector::ExFat,
        key: None,
        directory: "/",
        name: "hello.txt",
        path: "/hello.txt",
        content: b"Hello, exFAT!",
    },
    // AES-256-XTS, and names with AES-256-CTS.
    Case {
        image: EXT,
        format: DetectedBootSector::Ext,
        key: Some("tracium-fscrypt-v2-fixture"),
        directory: "/v2_dir",
        name: "hello.txt",
        path: "/v2_dir/hello.txt",
        content: b"v2 hello\n",
    },
    Case {
        image: EXT,
        format: DetectedBootSector::Ext,
        key: Some("tracium-fscrypt-v2-adiantum-fixture"),
        directory: "/v2_adiantum_dir",
        name: "hello.txt",
        path: "/v2_adiantum_dir/hello.txt",
        content: b"adiantum hello\n",
    },
    Case {
        image: EXT,
        format: DetectedBootSector::Ext,
        key: Some("tracium-fscrypt-v2-hctr2-fixture"),
        directory: "/v2_hctr2_dir",
        name: "hello.txt",
        path: "/v2_hctr2_dir/hello.txt",
        content: b"hctr2 hello\n",
    },
];

/// Checks each case. A wrong result panics, which ends the kernel.
pub(super) fn check() {
    // A driver makes its registry one time, when the system loads it.
    let registry = default_registry();
    for case in &CASES {
        console::print(format_args!("{}\n", case.path));
        case.check(&registry);
    }
}

impl Case {
    fn check(&self, registry: &DriverRegistry) {
        let keys = self.key.map(|text| {
            let key: [u8; 64] = Sha512::digest(text).into();
            FscryptKeySpec::v2(key.to_vec())
        });
        let options = FilesystemOpenOptions::new().with_fscrypt_keys(keys.into_iter().collect());

        let detected = examine("detect", || Ok(detect_boot_sector_at(self.image, 0)?));
        assert_eq!(detected, self.format);
        let volume = examine("open the volume", || {
            let source: Box<dyn ReadAt> = try_box(self.image)?;
            registry.open_with_options(source, detected, &options)
        });
        let entries = examine("list the directory", || volume.read_dir(self.directory));
        assert!(has_file(&entries, self.name), "{entries:?}");
        // The first read also makes the cipher and the caches.
        let file = examine("open the file and read it", || {
            let file = self.open(&*volume)?;
            self.read(&*volume, &file)?;
            Ok(file)
        });
        examine("read it again", || self.read(&*volume, &file));
    }

    fn open(&self, volume: &dyn TargetFilesystem) -> FsResult<OpenedFile> {
        match volume.open(self.path)? {
            OpenedTarget::File(file) => Ok(file),
            OpenedTarget::Directory(_) => panic!("{} is a directory", self.path),
        }
    }

    fn read(&self, volume: &dyn TargetFilesystem, file: &OpenedFile) -> FsResult<()> {
        let mut buffer = [0; 64];
        let count = volume.read_open_file(file, 0, &mut buffer)?;
        assert!(buffer[..count].starts_with(self.content), "{buffer:?}");
        Ok(())
    }
}

fn has_file(entries: &[FsEntry], name: &str) -> bool {
    entries
        .iter()
        .any(|entry| entry.name == name && !entry.metadata.is_dir)
}

/// Returns the result of `operation`. Each of its allocations fails one time,
/// which must give an error and not stop the kernel.
fn examine<T>(name: &str, operation: impl Fn() -> FsResult<T>) -> T {
    let (result, depth) = stack::depth(&operation);
    let result = result.unwrap_or_else(|error| panic!("{name}: {error}"));

    let mut number = 0;
    loop {
        HEAP.watch(Some(number));
        let attempt = operation();
        let count = HEAP.stop();
        match attempt {
            Ok(_) if count <= number => break,
            // An operation can do without the memory.
            Ok(_) => {}
            Err(error) if error.kind() == FsErrorKind::OutOfMemory => {}
            Err(error) => panic!("{name}: without allocation {number}: {error}"),
        }
        number += 1;
    }
    console::print(format_args!(
        "  {name}: {number} allocations, {depth} bytes of stack\n"
    ));
    assert!(depth <= STACK_LIMIT, "{name} uses too much stack");
    result
}
