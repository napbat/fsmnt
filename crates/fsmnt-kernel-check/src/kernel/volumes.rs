//! Opens volumes, and lists and reads them, as the driver of a system does for a
//! request.

use alloc::boxed::Box;
use alloc::vec;

use fsmnt_device::{DetectedBootSector, ReadAt, detect_boot_sector_at};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::{BitLockerDriver, registry_with_bitlocker};
use fsmnt_parser_core::memory::try_box;
use fsmnt_vfs::{FsError, FsResult, OpenedFile, TargetFilesystem};
use sha2::{Digest, Sha512};

use super::changes;
use super::console;
use super::examine::{Limit, examine};
use super::image::{Image, image};
use super::managed;
use super::requests::{self, Source};

/// The lines `1` to `3000`.
pub(super) static NUMBERS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/numbers.txt"));

/// The fscrypt master key of a file.
#[derive(Clone, Copy)]
pub(super) enum Key {
    /// The hash of a text.
    HashOf(&'static str),
    /// The bytes from 0 to 63.
    Counting,
}

impl Key {
    fn bytes(self) -> [u8; 64] {
        match self {
            Self::HashOf(text) => Sha512::digest(text).into(),
            Self::Counting => core::array::from_fn(|index| index.to_le_bytes()[0]),
        }
    }
}

/// A file of a volume.
pub(super) struct Case {
    pub(super) name: &'static str,
    pub(super) format: DetectedBootSector,
    pub(super) key: Option<Key>,
    pub(super) path: &'static str,
    /// The start of the file.
    pub(super) content: &'static [u8],
}

static CASES: [(Image, Case); 13] = [
    (
        image!("apfs"),
        Case::new(
            "APFS",
            DetectedBootSector::Apfs,
            "/docs/numbers.txt",
            NUMBERS,
        ),
    ),
    (
        image!("bitlocker"),
        Case::new(
            "BitLocker",
            DetectedBootSector::BitLocker,
            "/docs/new.txt",
            b"new\nnew\n",
        ),
    ),
    (
        image!("btrfs"),
        Case::new(
            "Btrfs with zstd",
            DetectedBootSector::Btrfs,
            "/docs/numbers.txt",
            NUMBERS,
        ),
    ),
    (
        image!("exfat"),
        Case::new(
            "exFAT",
            DetectedBootSector::ExFat,
            "/hello.txt",
            b"Hello, exFAT!",
        ),
    ),
    // AES-256-XTS, and names with AES-256-CTS.
    (
        image!("ext"),
        Case {
            key: Some(Key::HashOf("tracium-fscrypt-v2-fixture")),
            ..Case::new(
                "ext4",
                DetectedBootSector::Ext,
                "/v2_dir/hello.txt",
                b"v2 hello\n",
            )
        },
    ),
    (
        image!("ext"),
        Case {
            key: Some(Key::HashOf("tracium-fscrypt-v2-adiantum-fixture")),
            ..Case::new(
                "ext4 with Adiantum",
                DetectedBootSector::Ext,
                "/v2_adiantum_dir/hello.txt",
                b"adiantum hello\n",
            )
        },
    ),
    (
        image!("ext"),
        Case {
            key: Some(Key::HashOf("tracium-fscrypt-v2-hctr2-fixture")),
            ..Case::new(
                "ext4 with HCTR2",
                DetectedBootSector::Ext,
                "/v2_hctr2_dir/hello.txt",
                b"hctr2 hello\n",
            )
        },
    ),
    // Clusters with LZ4.
    (
        image!("f2fs-lz4"),
        Case::new(
            "F2FS with LZ4",
            DetectedBootSector::F2fs,
            "/library-0.so",
            b"dbljkghpneebmal ogncndlaipdbhabl  nhnmnimfecghfojh paflh mpld9000000\n",
        ),
    ),
    // Only `fsync` wrote the file, after the last checkpoint.
    (
        image!("f2fs-unclean"),
        Case::new(
            "F2FS after an unclean stop",
            DetectedBootSector::F2fs,
            "/synced/was-inline",
            b"heohijfkpbjelkabionocfjgdpkgilmnf mecheoancnhc h fejdjmkaleho6500000\n",
        ),
    ),
    // Names with AES-256-HCTR2 and IV_INO_LBLK_64, in a casefolded directory.
    (
        image!("f2fs-hctr2"),
        Case {
            key: Some(Key::Counting),
            ..Case::new(
                "F2FS with HCTR2",
                DetectedBootSector::F2fs,
                "/crypt-hctr2-casefold/content",
                b"a secret\n",
            )
        },
    ),
    (
        image!("ntfs"),
        Case::new(
            "NTFS",
            DetectedBootSector::Ntfs,
            "/docs/new.txt",
            b"new\nnew\n",
        ),
    ),
    (
        image!("qnx6"),
        Case::new(
            "QNX6",
            DetectedBootSector::Qnx6,
            "/subdir/inner.txt",
            b"inside the subdirectory\n",
        ),
    ),
    (
        image!("qnx6"),
        Case::new(
            "QNX6 with an indirect block",
            DetectedBootSector::Qnx6,
            "/indirect.bin",
            [[0; 512], [1; 512]].as_flattened(),
        ),
    ),
];

static MANAGED: Case = Case::new(
    "ext2 on LVM on RAID 5",
    DetectedBootSector::Ext,
    "/numbers",
    NUMBERS,
);
static DEGRADED: Case = Case::new(
    "the same without a disk",
    DetectedBootSector::Ext,
    "/numbers",
    NUMBERS,
);

static POOL: Case = Case::new(
    "NTFS on a parity of Storage Spaces, with a cache",
    DetectedBootSector::Ntfs,
    "/docs/new.txt",
    b"new\nnew\n",
);
static DEGRADED_POOL: Case = Case::new(
    "the same without a disk of the pool",
    DetectedBootSector::Ntfs,
    "/docs/new.txt",
    b"new\nnew\n",
);

/// Checks each volume. A wrong result panics, which ends the kernel.
pub(super) fn check() {
    // A driver makes its registry one time, when the system loads it.
    let registry = registry_with_bitlocker(BitLockerDriver::new());
    for (image, case) in &CASES {
        case.check(&registry, || Ok(try_box(Source(*image))?));
    }
    let disks = [image!("raid-1"), image!("raid-2"), image!("raid-3")];
    MANAGED.check(&registry, || Ok(try_box(Source(managed::volume(&disks)?))?));
    DEGRADED.check(&registry, || {
        Ok(try_box(Source(managed::volume(&disks[1..])?))?)
    });
    let pool = [image!("pool-1"), image!("pool-2"), image!("pool-3")];
    for (case, disks) in [(&POOL, &pool[..]), (&DEGRADED_POOL, &pool[1..])] {
        case.check(&registry, || {
            Ok(try_box(Source(managed::partition(disks)?))?)
        });
    }
    changes::check(&registry);
}

impl Case {
    pub(super) const fn new(
        name: &'static str,
        format: DetectedBootSector,
        path: &'static str,
        content: &'static [u8],
    ) -> Self {
        Self {
            name,
            format,
            key: None,
            path,
            content,
        }
    }

    /// Opens the volume, lists the directory of the file and reads the file.
    pub(super) fn check(
        &'static self,
        registry: &DriverRegistry,
        source: impl Fn() -> FsResult<Box<dyn ReadAt>>,
    ) {
        console::print(format_args!("{}\n", self.name));
        let keys = self.key.map(|key| FscryptKeySpec::v2(key.bytes().to_vec()));
        let options = FilesystemOpenOptions::new().with_fscrypt_keys(keys.into_iter().collect());
        let open = || {
            let source = source()?;
            let detected = detect_boot_sector_at(&source, 0)?;
            assert_eq!(detected, self.format);
            registry.open_with_options(source, detected, &options)
        };

        let volume = examine("open the volume", Limit::Open, open);
        examine("list the directory", Limit::Request, || self.list(&*volume));
        let mut buffer = vec![0; self.content.len()];
        // The first read also makes the cipher and the caches.
        let file = examine("open the file and read it", Limit::Request, || {
            let file = self.open(&*volume)?;
            self.read(&*volume, &file, &mut buffer)?;
            Ok(file)
        });
        examine("read it again", Limit::Request, || {
            self.read(&*volume, &file, &mut buffer)
        });
        requests::check(self, open().expect("open the volume again"));
    }

    pub(super) fn list(&self, volume: &dyn TargetFilesystem) -> FsResult<()> {
        let (directory, name) = self.path.rsplit_once('/').expect("an absolute path");
        let entries = volume.read_dir(if directory.is_empty() { "/" } else { directory })?;
        let found = entries
            .iter()
            .any(|entry| entry.name == name && !entry.metadata.is_dir);
        assert!(found, "{name} is not in {entries:?}");
        Ok(())
    }

    pub(super) fn open(&self, volume: &dyn TargetFilesystem) -> FsResult<OpenedFile> {
        volume.open(self.path)?.into_file()
    }

    pub(super) fn read(
        &self,
        volume: &dyn TargetFilesystem,
        file: &OpenedFile,
        buffer: &mut [u8],
    ) -> FsResult<()> {
        buffer.fill(0xFF);
        let mut filled = 0;
        while filled < buffer.len() {
            match volume.read_open_file(file, filled as u64, &mut buffer[filled..])? {
                0 => break,
                count => filled += count,
            }
        }
        assert!(buffer == self.content, "{} has wrong content", self.path);
        Ok(())
    }
}

/// Converts an error that only a mistake of the kernel causes.
pub(super) fn unexpected(error: impl core::error::Error + Send + Sync + 'static) -> FsError {
    FsError::format(error)
}
