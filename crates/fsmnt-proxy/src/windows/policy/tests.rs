//! Unit tests for the storage-device rule.

use super::is_storage_device;

#[test]
fn only_whole_devices_are_accepted() {
    const GUID: &str = "0a1b2c3d-4e5f-6071-8293-A4B5C6D7E8F9";

    for (path, expected) in [
        // The forms that `fsmnt-device-windows` opens.
        (r"\\.\PhysicalDrive0".to_string(), true),
        (r"\\.\PhysicalDrive15".to_string(), true),
        (r"\\.\physicaldrive1".to_string(), true),
        (r"\\.\C:".to_string(), true),
        (r"\\.\z:".to_string(), true),
        (format!(r"\\?\Volume{{{GUID}}}"), true),
        // Files, directories and streams on a device.
        (format!(r"\\?\Volume{{{GUID}}}\"), false),
        (format!(r"\\?\Volume{{{GUID}}}\Windows\win.ini"), false),
        (format!(r"\\?\Volume{{{GUID}}}:stream"), false),
        (r"\\.\C:\".to_string(), false),
        (r"\\.\C:\Windows\win.ini".to_string(), false),
        (r"\\.\C:file".to_string(), false),
        (r"\\.\PhysicalDrive0\..\C:\file".to_string(), false),
        (r"\\.\PhysicalDrive0\Partition1".to_string(), false),
        // Incomplete and similar names.
        (r"\\.\PhysicalDrive".to_string(), false),
        (r"\\.\PhysicalDrive-1".to_string(), false),
        (r"\\.\PhysicalDrive1 ".to_string(), false),
        ("\\\\.\\PhysicalDrive1\0".to_string(), false),
        (r"\\.\PhysicalDrivé1".to_string(), false),
        (r"\\.\1:".to_string(), false),
        (r"\\.\:".to_string(), false),
        (r"\\?\Volume{}".to_string(), false),
        (
            r"\\?\Volume{0a1b2c3d4e5f60718293a4b5c6d7e8f9}".to_string(),
            false,
        ),
        (format!(r"\\?\Volume{{{}}}", GUID.replace('0', "g")), false),
        // Other names.
        (r"C:".to_string(), false),
        (r"C:\file".to_string(), false),
        (r"\\?\C:\file".to_string(), false),
        (r"\\.\pipe\fsmnt-proxy".to_string(), false),
        (r"\\.\GLOBALROOT\Device\Harddisk0\DR0".to_string(), false),
        (r"\\server\share\file".to_string(), false),
        ("//./PhysicalDrive0".to_string(), false),
        (String::new(), false),
    ] {
        assert_eq!(is_storage_device(&path), expected, "{path:?}");
    }
}
