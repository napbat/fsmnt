use super::*;

#[test]
fn host_drive_info_new_defaults() {
    let info = HostDriveInfo::new(HostDriveId::new("0"), PathBuf::from("/dev/sda"));
    assert!(!info.accessible);
    assert!(info.size_bytes.is_none());
    assert!(info.model.is_none());
    assert!(info.serial_number.is_none());
    assert!(info.bus_type.is_none());
    assert!(info.access_error.is_none());
}

#[test]
fn host_drive_info_builder_chain() {
    let info = HostDriveInfo::new(HostDriveId::new("0"), PathBuf::from("/dev/sda"))
        .with_access(500_000_000_000)
        .with_model("Samsung SSD 980")
        .with_serial("S123456")
        .with_bus_type(HostDriveBusType::Nvme)
        .with_removable(false)
        .with_sector_size(512);

    assert!(info.accessible);
    assert_eq!(info.size_bytes, Some(500_000_000_000));
    assert_eq!(info.model.as_deref(), Some("Samsung SSD 980"));
    assert_eq!(info.serial_number.as_deref(), Some("S123456"));
    assert_eq!(info.bus_type, Some(HostDriveBusType::Nvme));
    assert_eq!(info.removable, Some(false));
    assert_eq!(info.sector_size, Some(512));
}

#[test]
fn host_drive_info_with_error() {
    let info = HostDriveInfo::new(HostDriveId::new("1"), PathBuf::from("/dev/sdb"))
        .with_error("access denied");

    assert!(!info.accessible);
    assert_eq!(info.access_error.as_deref(), Some("access denied"));
}

fn extent() -> PhysicalExtent {
    PhysicalExtent::new(HostDriveId::new("0"), 4096, 8192)
}

fn volume(id: &str, mounted: bool) -> LogicalVolume {
    let volume = LogicalVolume::new(LogicalVolumeId::new(id), PathBuf::from(id), vec![extent()]);
    if mounted {
        volume.with_mount_points(vec![PathBuf::from("/mnt/test")])
    } else {
        volume
    }
}

#[test]
fn auto_selects_only_candidate() {
    let selected =
        select_logical_volume(&extent(), &[volume("one", false)], None).expect("selection");
    assert_eq!(selected.id().as_str(), "one");
}

#[test]
fn auto_prefers_only_mounted_candidate() {
    let candidates = [volume("plain", false), volume("mounted", true)];
    let selected = select_logical_volume(&extent(), &candidates, None).expect("mounted selection");
    assert_eq!(selected.id().as_str(), "mounted");
}

#[test]
fn auto_rejects_ambiguous_candidates() {
    let candidates = [volume("one", false), volume("two", false)];
    let error = select_logical_volume(&extent(), &candidates, None)
        .expect_err("ambiguous selection must fail");
    assert_eq!(
        error.to_string(),
        "physical extent has several logical volumes: one, two"
    );
}

#[test]
fn explicit_selection_uses_identifier() {
    let candidates = [volume("one", true), volume("two", false)];
    let selected =
        select_logical_volume(&extent(), &candidates, Some(&LogicalVolumeId::new("two")))
            .expect("explicit selection");
    assert_eq!(selected.id().as_str(), "two");
}

#[test]
fn backing_match_allows_platform_length_difference() {
    let volume = LogicalVolume::new(
        LogicalVolumeId::new("shorter"),
        PathBuf::from("shorter"),
        vec![PhysicalExtent::new(HostDriveId::new("0"), 4096, 4096)],
    );
    assert!(volume.is_backed_by(&PhysicalExtent::new(HostDriveId::new("0"), 4096, 8192,)));
}
