//! The volumes of Windows that `testdata/gen-fixtures.sh` gets. Without them, the test
//! does nothing.

use std::fmt::Write as _;
use std::path::Path;

use fsmnt_testkit::SharedImage;
use nt_bitlocker::io::{ReadAt as _, WriteAt};
use nt_bitlocker::{BitLockerError, BitLockerVolume, Credential, UnlockMethod};
use sha2::{Digest, Sha256};

fn sum_of(volume: &impl nt_bitlocker::io::ReadAt) -> String {
    let mut bytes = vec![0; usize::try_from(volume.size().unwrap()).unwrap()];
    volume.read_exact_at(0, &mut bytes).unwrap();
    Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").unwrap();
            text
        })
}

#[test]
fn each_volume_has_the_plaintext_of_cryptsetup() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let Ok(list) = std::fs::read_to_string(directory.join("images.conf")) else {
        return;
    };
    for entry in list.split("\n[") {
        let name = entry.trim_start_matches('[').split(']').next().unwrap();
        let field = |key: &str| {
            let value = entry.lines().find_map(|line| line.strip_prefix(key));
            value.unwrap_or_default().to_owned()
        };
        let image = std::fs::read(directory.join(name).with_extension("img")).unwrap();
        let image = SharedImage::new(image);
        let locked = match BitLockerVolume::open(image.clone()) {
            Ok(locked) => locked,
            Err(BitLockerError::EncryptOnWrite) => {
                assert!(field("SHA256SUM=").is_empty(), "{name}");
                continue;
            }
            Err(error) => panic!("{name}: {error}"),
        };
        let password = field("RP=");
        let credential = if password.is_empty() {
            Credential::ClearKey
        } else {
            Credential::RecoveryPassword(password.into())
        };
        let volume = locked.unlock(&UnlockMethod::Credential(credential));
        let volume = volume.unwrap().into_writable().unwrap();
        assert_eq!(sum_of(&volume), field("SHA256SUM="), "{name}");

        // The same plaintext must give the bytes that Windows wrote.
        let before = sum_of(&image);
        let mut start = vec![0; 8 * 1024 * 1024];
        volume.read_exact_at(0, &mut start).unwrap();
        volume.write_all_at(0, &start).unwrap();
        assert_eq!(sum_of(&image), before, "{name}");
    }
}
