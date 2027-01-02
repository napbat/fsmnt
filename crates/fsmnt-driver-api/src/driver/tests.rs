//! Tests of the driver selection.

use super::*;
use crate::DriverRegistry;
use fsmnt_parser_core::io::Cursor;
use fsmnt_testkit::SharedImage;
use fsmnt_vfs::{FsEntry, FsMetadata};

/// The typed error of a request that no driver can honour.
fn open_error<T>(result: FsResult<T>) -> OpenError {
    match result {
        Err(FsError::Format(error)) => *error.downcast().expect("an OpenError"),
        Err(error) => panic!("unexpected error: {error}"),
        Ok(_) => panic!("the request must fail"),
    }
}

struct NullFs;

impl TargetFilesystem for NullFs {
    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::NotFound(path.to_string()))
    }
    fn try_exists(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }
    fn try_is_dir(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }
    fn try_is_file(&self, _path: &str) -> FsResult<bool> {
        Ok(false)
    }
    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        Err(FsError::NotFound(path.to_string()))
    }
    fn read_dir(&self, _path: &str) -> FsResult<Vec<FsEntry>> {
        Ok(Vec::new())
    }
}

struct NullDriver;

impl FilesystemDriver for NullDriver {
    fn name(&self) -> &'static str {
        "null"
    }
    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Ntfs
    }
    fn open(
        &self,
        _reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Ok(Box::new(NullFs))
    }
}

struct ProbeDriver;

impl FilesystemDriver for ProbeDriver {
    fn name(&self) -> &'static str {
        "probe"
    }

    fn supports(&self, _detected: DetectedBootSector) -> bool {
        false
    }

    fn probe_devices(
        &self,
        _devices: &DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Option<DetectedBootSector>> {
        Ok((detected == DetectedBootSector::Unknown).then_some(DetectedBootSector::Ntfs))
    }

    fn open(
        &self,
        _reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Ok(Box::new(NullFs))
    }
}

#[test]
fn empty_registry_reports_no_driver() {
    let registry = DriverRegistry::new();
    let reader = Box::new(Cursor::new(vec![0u8; 512]));
    let error = open_error(registry.open(reader, DetectedBootSector::Ntfs));
    assert!(error.to_string().contains("none registered"));
    assert_eq!(
        error,
        OpenError::NoDriver {
            detected: DetectedBootSector::Ntfs,
            available: Vec::new(),
        }
    );
}

#[test]
fn finds_supporting_driver() {
    let mut registry = DriverRegistry::new();
    registry.register(Box::new(NullDriver));

    assert!(registry.find(DetectedBootSector::Ntfs).is_some());
    assert!(registry.find(DetectedBootSector::Ext).is_none());
    assert_eq!(registry.names(), ["null"]);

    let reader = Box::new(Cursor::new(vec![0u8; 512]));
    assert!(registry.open(reader, DetectedBootSector::Ntfs).is_ok());
}

#[test]
fn a_driver_without_recovery_support_rejects_it_rather_than_ignoring_it() {
    let mut registry = DriverRegistry::new();
    registry.register(Box::new(NullDriver));

    // Both options change which metadata is read, so silently opening
    // the primary instead would misrepresent what was mounted.
    for (options, expected) in [
        (
            FilesystemOpenOptions::new().with_ext_backup_superblock(Some(1)),
            OpenError::UnsupportedBackup {
                driver: "null",
                group: 1,
            },
        ),
        (
            FilesystemOpenOptions::new().with_salvage(true),
            OpenError::UnsupportedSalvage { driver: "null" },
        ),
    ] {
        let reader = Box::new(Cursor::new(vec![0u8; 512]));
        let result = registry.open_with_options(reader, DetectedBootSector::Ntfs, &options);
        assert_eq!(open_error(result), expected);
    }

    // The default options still open normally.
    let reader = Box::new(Cursor::new(vec![0u8; 512]));
    assert!(
        registry
            .open_with_options(
                reader,
                DetectedBootSector::Ntfs,
                &FilesystemOpenOptions::new()
            )
            .is_ok()
    );
}

#[test]
fn device_geometry_probe_can_select_an_unknown_format() {
    let mut registry = DriverRegistry::new();
    registry.register(Box::new(ProbeDriver));
    let member = fsmnt_device::DeviceMember::new(
        fsmnt_device::SourceMemberId::Synthetic("probe".to_string()),
        Box::new(Cursor::new(vec![0_u8; 512])),
        512,
        512,
    )
    .expect("device member");
    assert!(
        registry
            .open_devices(
                fsmnt_device::DeviceSet::new(member),
                DetectedBootSector::Unknown
            )
            .is_ok()
    );
}

#[test]
fn filesystem_root_specs_round_trip() {
    for root in [
        FilesystemRoot::Default,
        FilesystemRoot::TopLevel,
        FilesystemRoot::Path("root/snapshot:1".to_string()),
        FilesystemRoot::Id(256),
        FilesystemRoot::Index(2),
        FilesystemRoot::Name("Macintosh HD - Data".to_string()),
        FilesystemRoot::Role("data".to_string()),
    ] {
        assert_eq!(
            root.to_string().parse::<FilesystemRoot>(),
            Ok(root),
            "selector should round-trip"
        );
    }
}

#[test]
fn malformed_filesystem_root_specs_are_rejected() {
    for value in [
        "",
        "root",
        "path:",
        "id:",
        "id:not-a-number",
        "index:-1",
        "role:",
        "unknown:value",
    ] {
        assert!(
            value.parse::<FilesystemRoot>().is_err(),
            "{value:?} must be rejected"
        );
    }
}

#[test]
fn default_driver_contract_rejects_explicit_roots() {
    let mut registry = DriverRegistry::new();
    registry.register(Box::new(NullDriver));
    let reader = Box::new(Cursor::new(vec![0_u8; 512]));
    let root = FilesystemRoot::Path("child".to_string());
    let options = FilesystemOpenOptions::new().with_root(root.clone());
    let result = registry.open_with_options(reader, DetectedBootSector::Ntfs, &options);
    assert_eq!(
        open_error(result),
        OpenError::UnsupportedRoot {
            driver: "null",
            root
        }
    );
}

#[test]
fn member_discovery_includes_the_inspected_member_and_deduplicates() {
    let inspected = FilesystemMemberId::new(b"member-b".to_vec());
    let member_a = FilesystemMemberId::new(b"member-a".to_vec());
    let discovery = FilesystemMemberDiscovery::new(
        DetectedBootSector::Btrfs,
        inspected.clone(),
        vec![member_a.clone(), inspected.clone(), member_a.clone()],
    );

    assert_eq!(discovery.member(), &inspected);
    assert_eq!(discovery.required_members(), &[member_a, inspected]);
    assert!(discovery.requires(discovery.member()));
}

#[test]
fn a_driver_without_write_support_says_so() {
    let mut registry = DriverRegistry::new();
    registry.register(Box::new(NullDriver));
    // The driver must refuse before it looks at the source.
    let device = || Box::new(SharedImage::new(Vec::new()));
    let options = FilesystemOpenOptions::new();
    assert!(matches!(
        registry.open_writable(device(), DetectedBootSector::Ntfs, &options),
        Err(FsError::Unsupported(_))
    ));
    assert!(matches!(
        open_error(registry.open_writable(device(), DetectedBootSector::ExFat, &options)),
        OpenError::NoDriver { .. }
    ));
}
