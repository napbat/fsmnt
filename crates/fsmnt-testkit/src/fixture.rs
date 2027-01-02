//! Fixture files and opt-in host devices.

use std::path::{Path, PathBuf};

/// Resolves a fixture path relative to a crate's manifest directory.
#[must_use]
pub fn fixture_path(manifest_dir: impl AsRef<Path>, relative_path: impl AsRef<Path>) -> PathBuf {
    manifest_dir.as_ref().join(relative_path)
}

/// Reads a required binary fixture.
///
/// `regeneration_hint` is included in the panic message so a missing fixture is
/// actionable in local development and CI.
///
/// # Panics
///
/// Panics when the fixture cannot be read.
#[must_use]
pub fn read_required_fixture(
    manifest_dir: impl AsRef<Path>,
    relative_path: impl AsRef<Path>,
    regeneration_hint: &str,
) -> Vec<u8> {
    let path = fixture_path(manifest_dir, relative_path);
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "failed to read fixture {}: {error}\n{regeneration_hint}",
            path.display()
        )
    })
}

/// Reads an optional binary fixture, returning `None` when it is absent.
///
/// I/O errors other than a missing file still panic because they indicate a
/// broken fixture rather than an intentionally ungenerated one.
///
/// # Panics
///
/// Panics when the fixture exists but cannot be read.
#[must_use]
pub fn read_optional_fixture(
    manifest_dir: impl AsRef<Path>,
    relative_path: impl AsRef<Path>,
) -> Option<Vec<u8>> {
    let path = fixture_path(manifest_dir, relative_path);
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("failed to read fixture {}: {error}", path.display()),
    }
}

/// Reads an optional fixture and decompresses it, for a file that `zstd --long=27` made.
///
/// # Panics
///
/// Panics when the fixture exists but cannot be read or decompressed.
#[cfg(feature = "zstd")]
#[must_use]
pub fn read_zstd_fixture(
    manifest_dir: impl AsRef<Path>,
    relative_path: impl AsRef<Path>,
) -> Option<Vec<u8>> {
    let data = read_optional_fixture(manifest_dir, relative_path)?;
    let mut decoder = zstd::stream::read::Decoder::new(data.as_slice()).expect("a zstd file");
    decoder.window_log_max(27).expect("a window of 128 MiB");
    let mut output = Vec::new();
    std::io::Read::read_to_end(&mut decoder, &mut output).expect("decompress the fixture");
    Some(output)
}

/// Read a non-empty host device identifier from an environment variable.
///
/// Live-device integration tests use this opt-in boundary so ordinary test
/// runs never touch host block devices.
#[must_use]
pub fn live_device_id(variable: &str) -> Option<String> {
    std::env::var(variable)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    #[test]
    fn absent_live_device_configuration_skips_cleanly() {
        let variable = "FSMNT_TESTKIT_UNSET_LIVE_DEVICE";
        assert_eq!(super::live_device_id(variable), None);
    }
}
