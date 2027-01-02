//! The copies of the metadata, and the state of the checkpoint.

use fs_f2fs::io::NoProgress;
use fs_f2fs::{F2fs, F2fsError, F2fsView, FscryptPolicyKind};
use fsmnt_testkit::CountingReader;

use crate::fixture;

const BLOCK: usize = 4096;

fn resolve(volume: &F2fs<&[u8]>, path: &str) -> Result<u32, F2fsError> {
    volume.resolve_path(path.split('/').map(str::as_bytes))
}

#[test]
fn the_second_superblock_replaces_a_damaged_one() {
    let mut image = fixture::features().to_vec();
    image[1024 + 500] ^= 1;
    let volume = F2fs::new(image.as_slice()).expect("the second superblock is valid");
    assert_eq!(volume.superblock_copy(), 1);
    assert_eq!(
        volume.superblock().uuid(),
        &image[BLOCK + 1024 + 108..][..16]
    );
    drop(volume);
    image[BLOCK + 1024 + 500] ^= 1;
    let error = F2fs::new(image.as_slice()).expect_err("both are damaged");
    assert!(matches!(error, F2fsError::InvalidSuperblock(_)), "{error}");
    let error = F2fs::new(vec![0; 100_000]).expect_err("there is no volume");
    assert!(matches!(error, F2fsError::InvalidMagic), "{error}");
}

#[test]
fn the_older_checkpoint_replaces_a_damaged_one() {
    let mut image = fixture::features().to_vec();
    let version = |image: &[u8]| F2fs::new(image).map(|volume| volume.checkpoint().version());
    let newest = version(&image).expect("open the image");
    let first_pack = 512 * BLOCK;
    let packs = [first_pack, first_pack + 512 * BLOCK];
    let newest_pack = packs
        .into_iter()
        .find(|pack| image[*pack..][..8] == newest.to_le_bytes());
    image[newest_pack.expect("one pack has this version") + 20] ^= 1;
    // The older state can have another root, but not another version.
    if let Ok(older) = version(&image) {
        assert_eq!(older, newest - 1);
    }
    for pack in packs {
        image[pack + 24] ^= 1;
        image[pack + 20] = 0xA5;
    }
    let error = version(&image).expect_err("both packs are damaged");
    assert!(matches!(error, F2fsError::NoValidCheckpoint(_)), "{error}");
}

#[test]
fn the_view_of_the_checkpoint_has_no_later_change() {
    let image = fixture::unclean();
    let recovered = F2fs::new(image).expect("open the image");
    assert!(!recovered.checkpoint().is_clean());
    assert!(recovered.recovery().inodes > 30);
    assert!(recovered.recovery().names >= 30);
    let checkpoint = F2fs::from_devices(vec![Some(image)], F2fsView::Checkpoint);
    let checkpoint = checkpoint.expect("open the image");
    assert_eq!(checkpoint.recovery(), fs_f2fs::F2fsRecovery::default());

    let size = |volume: &F2fs<&[u8]>, path: &str| {
        let inode = resolve(volume, path).expect("the file exists");
        volume.inode(inode).expect("an inode").size()
    };
    assert_eq!(size(&checkpoint, "synced/shrinks"), 5_000_000);
    assert_eq!(size(&recovered, "synced/shrinks"), 1_000_000);
    let error = resolve(&checkpoint, "synced/new-large").expect_err("the file is newer");
    assert!(matches!(error, F2fsError::NotFound), "{error}");
    assert_eq!(size(&recovered, "synced/new-large"), 6_000_000);
}

#[test]
fn a_casefolded_directory_ignores_the_case() {
    let volume = fixture::open(fixture::features());
    for folder in ["casefold", "crypt-v2-casefold"] {
        let directory = resolve(&volume, folder).expect("the directory exists");
        let [exact, other] = if folder == "casefold" {
            ["File-0023", "fILE-0023"]
        } else {
            ["Large", "LARGE"]
        };
        let exact = volume
            .lookup(directory, exact.as_bytes())
            .expect("exact name");
        let other = volume
            .lookup(directory, other.as_bytes())
            .expect("other case");
        assert_eq!(exact, other);
        let error = volume
            .lookup(directory, b"absent")
            .expect_err("no such name");
        assert!(matches!(error, F2fsError::NotFound), "{error}");
    }
    let root = volume.lookup(fs_f2fs::F2FS_ROOT_INODE, b"INLINE");
    assert!(matches!(root, Err(F2fsError::NotFound)));
}

#[test]
fn a_policy_names_its_key() {
    let volume = F2fs::new(fixture::features()).expect("open the image");
    let policy = |path| {
        let inode = resolve(&volume, path).expect("the directory exists");
        volume.fscrypt_policy(inode).expect("read the policy")
    };
    assert_eq!(policy("casefold"), None);
    let policy = [policy("crypt-v1"), policy("crypt-v2-iv64")];
    let kinds = policy.map(|policy| policy.expect("the directory is encrypted").kind);
    assert_eq!(kinds, [FscryptPolicyKind::V1, FscryptPolicyKind::V2]);
}

#[test]
fn only_the_reads_of_a_missing_device_fail() {
    let first = fixture::image("devices-1").expect("Git tracks this fixture");
    let volume = F2fs::from_devices(vec![Some(first), None], F2fsView::Recovered);
    let volume = match volume {
        Ok(volume) => volume,
        Err(error) => {
            assert!(
                matches!(error, F2fsError::MissingDevice { index: 1 }),
                "{error}"
            );
            return;
        }
    };
    let results = fixture::walk(&volume)
        .into_iter()
        .skip(1)
        .map(|(_, inode)| {
            let file = volume.open_file(inode)?;
            file.read_all(&volume)
        });
    let missing = results
        .filter(|result| matches!(result, Err(F2fsError::MissingDevice { index: 1 })))
        .count();
    assert_ne!(missing, 0);
}

#[test]
fn a_scan_needs_fewer_reads_than_a_walk() {
    let volume = F2fs::new(CountingReader::new(fixture::features())).expect("open the image");
    let count = |action: &dyn Fn()| {
        let reader = volume.reader().expect("the device");
        reader.reset_stats();
        action();
        reader.stats().read_calls()
    };
    let scan = count(&|| {
        volume.scan(&mut NoProgress, |_| {}).expect("scan");
    });
    let walk = count(&|| {
        for (_, inode) in fixture::walk(&volume) {
            volume.inode(inode).expect("an inode");
        }
    });
    assert!(scan * 5 < walk, "{scan} and {walk}");

    let error = volume
        .scan(&mut |_, _| false, |_| {})
        .expect_err("cancelled");
    assert!(matches!(error, F2fsError::Cancelled), "{error}");
}
