//! App execution links.

use super::*;

/// Helper: encode a UTF-16LE null-terminated string.
fn utf16le_null(s: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend_from_slice(&[0x00, 0x00]); // null terminator
    bytes
}

#[test]
fn test_app_exec_link_full() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes()); // version
    data.extend_from_slice(&utf16le_null("Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
    data.extend_from_slice(&utf16le_null("Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"));
    data.extend_from_slice(&utf16le_null(r"C:\Program Files\WindowsApps\wt.exe"));
    data.extend_from_slice(&utf16le_null("0"));

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let ael = rp.as_app_exec_link().unwrap();

    assert_eq!(ael.version(), 3);
    assert_eq!(
        ael.package_id().unwrap(),
        "Microsoft.WindowsTerminal_8wekyb3d8bbwe"
    );
    assert_eq!(
        ael.entry_point().unwrap(),
        "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App"
    );
    assert_eq!(
        ael.executable().unwrap(),
        r"C:\Program Files\WindowsApps\wt.exe"
    );
    assert_eq!(ael.application_type().unwrap().unwrap(), "0");
}

#[test]
fn test_app_exec_link_three_strings() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&utf16le_null("PackageId"));
    data.extend_from_slice(&utf16le_null("EntryPoint"));
    data.extend_from_slice(&utf16le_null("Executable"));
    // No application_type

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let ael = rp.as_app_exec_link().unwrap();

    assert_eq!(ael.package_id().unwrap(), "PackageId");
    assert_eq!(ael.entry_point().unwrap(), "EntryPoint");
    assert_eq!(ael.executable().unwrap(), "Executable");
    assert!(ael.application_type().is_none());
}

#[test]
fn test_app_exec_link_wrong_tag() {
    let data = 3u32.to_le_bytes();
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_app_exec_link().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::APPEXECLINK && actual == reparse_tags::MOUNT_POINT)
    );
}

#[test]
fn test_app_exec_link_truncated_header() {
    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &[0x03, 0x00, 0x00]);
    let err = rp.as_app_exec_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_app_exec_link_too_few_strings() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&utf16le_null("OnlyOne"));
    data.extend_from_slice(&utf16le_null("OnlyTwo"));
    // Only 2 strings — need at least 3

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let err = rp.as_app_exec_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("fewer than 3")
    ));
}

#[test]
fn test_app_exec_link_empty_strings() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&utf16le_null(""));
    data.extend_from_slice(&utf16le_null(""));
    data.extend_from_slice(&utf16le_null(""));

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let ael = rp.as_app_exec_link().unwrap();
    assert_eq!(ael.package_id().unwrap(), "");
    assert_eq!(ael.entry_point().unwrap(), "");
    assert_eq!(ael.executable().unwrap(), "");
}

#[test]
fn test_app_exec_link_unicode_paths() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&utf16le_null("パッケージ"));
    data.extend_from_slice(&utf16le_null("エントリ"));
    data.extend_from_slice(&utf16le_null("C:\\プログラム\\app.exe"));

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let ael = rp.as_app_exec_link().unwrap();
    assert_eq!(ael.package_id().unwrap(), "パッケージ");
    assert_eq!(ael.entry_point().unwrap(), "エントリ");
    assert_eq!(ael.executable().unwrap(), "C:\\プログラム\\app.exe");
}

#[test]
fn test_app_exec_link_odd_length_payload() {
    // AppExecLink with odd-length string data should fail early
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&[0x41, 0x00, 0x42]); // 3 bytes — odd
    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let err = rp.as_app_exec_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("odd number of bytes")
    ));
}

#[test]
fn test_app_exec_link_raw_bytes_accessors() {
    let mut data = Vec::new();
    data.extend_from_slice(&3u32.to_le_bytes());
    data.extend_from_slice(&utf16le_null("Pkg"));
    data.extend_from_slice(&utf16le_null("Entry"));
    data.extend_from_slice(&utf16le_null("Exec"));
    data.extend_from_slice(&utf16le_null("AppType"));

    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let ael = rp.as_app_exec_link().unwrap();

    // Raw UTF-16LE bytes (no trailing null) for each string.
    let pkg: Vec<u8> = "Pkg".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let entry: Vec<u8> = "Entry".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let exec: Vec<u8> = "Exec".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let app_type: Vec<u8> = "AppType"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();

    assert_eq!(ael.package_id_bytes(), &pkg[..]);
    assert_eq!(ael.entry_point_bytes(), &entry[..]);
    assert_eq!(ael.executable_bytes(), &exec[..]);
    assert_eq!(ael.application_type_bytes(), &app_type[..]);
}

#[test]
fn test_app_exec_link_minimum_header_size() {
    // Exactly 4 bytes (just the version, no strings) must be accepted by
    // the `data.len() < APP_EXEC_LINK_REPARSE_DATA_HEADER_SIZE` check, but
    // then rejected for having fewer than 3 strings. This pins the `<`
    // boundary (4 bytes is not "too small").
    let data = 3u32.to_le_bytes();
    let rp = make_reparse_point(reparse_tags::APPEXECLINK, &data);
    let err = rp.as_app_exec_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("fewer than 3")
    ));
}
