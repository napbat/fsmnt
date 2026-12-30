use super::*;

#[test]
fn test_as_u32_known_tags() {
    assert_eq!(NtfsReparseTag::MountPoint.as_u32(), 0xA000_0003);
    assert_eq!(NtfsReparseTag::SymbolicLink.as_u32(), 0xA000_000C);
    assert_eq!(NtfsReparseTag::LxSymlink.as_u32(), 0xA000_001D);
    assert_eq!(NtfsReparseTag::GlobalReparse.as_u32(), 0xA000_0019);
    assert_eq!(NtfsReparseTag::Wof.as_u32(), 0x8000_0017);
    assert_eq!(NtfsReparseTag::Dedup.as_u32(), 0x8000_0013);
    assert_eq!(NtfsReparseTag::Nfs.as_u32(), 0x8000_0014);
    assert_eq!(NtfsReparseTag::AppExecLink.as_u32(), 0x8000_001B);
    assert_eq!(NtfsReparseTag::StorageSync.as_u32(), 0x8000_001E);
    assert_eq!(NtfsReparseTag::Dfs.as_u32(), 0x8000_000A);
    assert_eq!(NtfsReparseTag::Dfsr.as_u32(), 0x8000_0012);
    assert_eq!(NtfsReparseTag::Wim.as_u32(), 0x8000_0008);
    assert_eq!(NtfsReparseTag::Sis.as_u32(), 0x8000_0007);
    assert_eq!(NtfsReparseTag::Cloud.as_u32(), 0x9000_001A);
    assert_eq!(NtfsReparseTag::ProjFs.as_u32(), 0x9000_001C);
    assert_eq!(NtfsReparseTag::AfUnix.as_u32(), 0x8000_0023);
    assert_eq!(NtfsReparseTag::LxFifo.as_u32(), 0x8000_0024);
    assert_eq!(NtfsReparseTag::LxChr.as_u32(), 0x8000_0025);
    assert_eq!(NtfsReparseTag::LxBlk.as_u32(), 0x8000_0026);
    assert_eq!(NtfsReparseTag::Wci.as_u32(), 0x8000_0018);
    assert_eq!(NtfsReparseTag::Wci1.as_u32(), 0x9000_1018);
    assert_eq!(NtfsReparseTag::WciTombstone.as_u32(), 0xA000_001F);
    assert_eq!(NtfsReparseTag::WciLink.as_u32(), 0xA000_0027);
    assert_eq!(NtfsReparseTag::WciLink1.as_u32(), 0xA000_1027);
    assert_eq!(NtfsReparseTag::Hsm.as_u32(), 0xC000_0004);
    assert_eq!(NtfsReparseTag::DriveExtender.as_u32(), 0x8000_0005);
    assert_eq!(NtfsReparseTag::Hsm2.as_u32(), 0x8000_0006);
    assert_eq!(NtfsReparseTag::Csv.as_u32(), 0x8000_0009);
    assert_eq!(NtfsReparseTag::FilterManager.as_u32(), 0x8000_000B);
    assert_eq!(NtfsReparseTag::IisCache.as_u32(), 0xA000_0010);
    assert_eq!(NtfsReparseTag::Appxstrm.as_u32(), 0xC000_0014);
    assert_eq!(NtfsReparseTag::FilePlaceholder.as_u32(), 0x8000_0015);
    assert_eq!(NtfsReparseTag::Dfm.as_u32(), 0x8000_0016);
    assert_eq!(NtfsReparseTag::Unhandled.as_u32(), 0x8000_0020);
    assert_eq!(NtfsReparseTag::OneDrive.as_u32(), 0x8000_0021);
    assert_eq!(NtfsReparseTag::ProjFsTombstone.as_u32(), 0xA000_0022);
    assert_eq!(NtfsReparseTag::StorageSyncFolder.as_u32(), 0x9000_0027);
}

#[test]
fn test_as_u32_unknown_tag() {
    assert_eq!(NtfsReparseTag::Unknown(0x1234_5678).as_u32(), 0x1234_5678);
    assert_eq!(NtfsReparseTag::Unknown(0).as_u32(), 0);
    assert_eq!(NtfsReparseTag::Unknown(u32::MAX).as_u32(), u32::MAX);
}

#[test]
fn test_is_microsoft_with_m_bit_set() {
    // M bit is 0x8000_0000 - all known Microsoft tags have this bit set
    assert!(NtfsReparseTag::MountPoint.is_microsoft()); // 0xA0000003
    assert!(NtfsReparseTag::SymbolicLink.is_microsoft()); // 0xA000000C
    assert!(NtfsReparseTag::Wof.is_microsoft()); // 0x80000017
    assert!(NtfsReparseTag::Cloud.is_microsoft()); // 0x9000001A
    assert!(NtfsReparseTag::ProjFs.is_microsoft()); // 0x9000001C
}

#[test]
fn test_is_microsoft_without_m_bit() {
    // Tags without M bit (third-party)
    assert!(!NtfsReparseTag::Unknown(0x0000_0000).is_microsoft());
    assert!(!NtfsReparseTag::Unknown(0x7FFF_FFFF).is_microsoft());
    assert!(!NtfsReparseTag::Unknown(0x0000_0001).is_microsoft());
}

#[test]
fn test_is_name_surrogate_with_n_bit_set() {
    // N bit is 0x2000_0000 - name surrogates represent another named entity
    assert!(NtfsReparseTag::MountPoint.is_name_surrogate()); // 0xA0000003
    assert!(NtfsReparseTag::SymbolicLink.is_name_surrogate()); // 0xA000000C
    assert!(NtfsReparseTag::LxSymlink.is_name_surrogate()); // 0xA000001D
    assert!(NtfsReparseTag::GlobalReparse.is_name_surrogate()); // 0xA0000019
}

#[test]
fn test_is_name_surrogate_without_n_bit() {
    // These tags are NOT name surrogates (no N bit)
    assert!(!NtfsReparseTag::Wof.is_name_surrogate()); // 0x80000017
    assert!(!NtfsReparseTag::Dedup.is_name_surrogate()); // 0x80000013
    assert!(!NtfsReparseTag::Cloud.is_name_surrogate()); // 0x9000001A
    assert!(!NtfsReparseTag::ProjFs.is_name_surrogate()); // 0x9000001C
    assert!(!NtfsReparseTag::Unknown(0x0000_0000).is_name_surrogate());
}

#[test]
fn test_is_directory_with_d_bit_set() {
    // D bit is 0x1000_0000 - indicates directory with tag can have children
    assert!(NtfsReparseTag::Cloud.is_directory()); // 0x9000001A
    assert!(NtfsReparseTag::ProjFs.is_directory()); // 0x9000001C
}

#[test]
fn test_is_directory_without_d_bit() {
    // These tags do NOT have D bit set
    assert!(!NtfsReparseTag::MountPoint.is_directory()); // 0xA0000003
    assert!(!NtfsReparseTag::SymbolicLink.is_directory()); // 0xA000000C
    assert!(!NtfsReparseTag::Wof.is_directory()); // 0x80000017
    assert!(!NtfsReparseTag::Unknown(0x0000_0000).is_directory());
}

#[test]
fn test_is_reserved_values() {
    assert!(NtfsReparseTag::Unknown(0).is_reserved());
    assert!(NtfsReparseTag::Unknown(1).is_reserved());
    assert!(NtfsReparseTag::Unknown(2).is_reserved());
}

#[test]
fn test_is_reserved_non_reserved_values() {
    assert!(!NtfsReparseTag::Unknown(3).is_reserved());
    assert!(!NtfsReparseTag::MountPoint.is_reserved());
    assert!(!NtfsReparseTag::SymbolicLink.is_reserved());
    assert!(!NtfsReparseTag::Unknown(0x8000_0000).is_reserved());
}

#[test]
fn test_from_u32_known_tags() {
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_0003),
        NtfsReparseTag::MountPoint
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_000C),
        NtfsReparseTag::SymbolicLink
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_001D),
        NtfsReparseTag::LxSymlink
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_0019),
        NtfsReparseTag::GlobalReparse
    );
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0017), NtfsReparseTag::Wof);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0013), NtfsReparseTag::Dedup);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0014), NtfsReparseTag::Nfs);
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_001B),
        NtfsReparseTag::AppExecLink
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_001E),
        NtfsReparseTag::StorageSync
    );
    assert_eq!(NtfsReparseTag::from_u32(0x8000_000A), NtfsReparseTag::Dfs);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0012), NtfsReparseTag::Dfsr);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0008), NtfsReparseTag::Wim);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0007), NtfsReparseTag::Sis);
    assert_eq!(
        NtfsReparseTag::from_u32(0x9000_001C),
        NtfsReparseTag::ProjFs
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0023),
        NtfsReparseTag::AfUnix
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0024),
        NtfsReparseTag::LxFifo
    );
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0025), NtfsReparseTag::LxChr);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0026), NtfsReparseTag::LxBlk);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0018), NtfsReparseTag::Wci);
    assert_eq!(NtfsReparseTag::from_u32(0x9000_1018), NtfsReparseTag::Wci1);
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_001F),
        NtfsReparseTag::WciTombstone
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_0027),
        NtfsReparseTag::WciLink
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_1027),
        NtfsReparseTag::WciLink1
    );
    assert_eq!(NtfsReparseTag::from_u32(0xC000_0004), NtfsReparseTag::Hsm);
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0005),
        NtfsReparseTag::DriveExtender
    );
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0006), NtfsReparseTag::Hsm2);
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0009), NtfsReparseTag::Csv);
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_000B),
        NtfsReparseTag::FilterManager
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_0010),
        NtfsReparseTag::IisCache
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xC000_0014),
        NtfsReparseTag::Appxstrm
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0015),
        NtfsReparseTag::FilePlaceholder
    );
    assert_eq!(NtfsReparseTag::from_u32(0x8000_0016), NtfsReparseTag::Dfm);
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0020),
        NtfsReparseTag::Unhandled
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x8000_0021),
        NtfsReparseTag::OneDrive
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xA000_0022),
        NtfsReparseTag::ProjFsTombstone
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x9000_0027),
        NtfsReparseTag::StorageSyncFolder
    );
}

#[test]
fn test_from_u32_cloud_variants() {
    // Cloud Files uses 0x9000X01A pattern where X is 0-F
    assert_eq!(NtfsReparseTag::from_u32(0x9000_001A), NtfsReparseTag::Cloud);
    assert_eq!(NtfsReparseTag::from_u32(0x9000_101A), NtfsReparseTag::Cloud);
    assert_eq!(NtfsReparseTag::from_u32(0x9000_201A), NtfsReparseTag::Cloud);
    assert_eq!(NtfsReparseTag::from_u32(0x9000_F01A), NtfsReparseTag::Cloud);
}

#[test]
fn test_from_u32_cloud_rejects_near_misses() {
    // Bits 16-27 must be zero for Cloud family
    assert_ne!(NtfsReparseTag::from_u32(0x9ABC_F01A), NtfsReparseTag::Cloud,);
    // Wrong low 12 bits
    assert_ne!(NtfsReparseTag::from_u32(0x9000_001B), NtfsReparseTag::Cloud,);
    // Wrong high nibble
    assert_ne!(NtfsReparseTag::from_u32(0x8000_001A), NtfsReparseTag::Cloud,);
}

#[test]
fn test_from_u32_unknown_tags() {
    assert_eq!(
        NtfsReparseTag::from_u32(0x1234_5678),
        NtfsReparseTag::Unknown(0x1234_5678)
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0x0000_0000),
        NtfsReparseTag::Unknown(0x0000_0000)
    );
    assert_eq!(
        NtfsReparseTag::from_u32(0xFFFF_FFFF),
        NtfsReparseTag::Unknown(0xFFFF_FFFF)
    );
}

#[test]
fn test_reparse_tags_constants() {
    assert_eq!(reparse_tags::RESERVED_ZERO, 0x0000_0000);
    assert_eq!(reparse_tags::RESERVED_ONE, 0x0000_0001);
    assert_eq!(reparse_tags::RESERVED_TWO, 0x0000_0002);
    assert_eq!(reparse_tags::MOUNT_POINT, 0xA000_0003);
    assert_eq!(reparse_tags::SYMLINK, 0xA000_000C);
    assert_eq!(reparse_tags::WOF, 0x8000_0017);
    assert_eq!(reparse_tags::DEDUP, 0x8000_0013);
    assert_eq!(reparse_tags::NFS, 0x8000_0014);
    assert_eq!(reparse_tags::APPEXECLINK, 0x8000_001B);
    assert_eq!(reparse_tags::CLOUD, 0x9000_001A);
    assert_eq!(reparse_tags::PROJFS, 0x9000_001C);
    assert_eq!(reparse_tags::LX_SYMLINK, 0xA000_001D);
    assert_eq!(reparse_tags::STORAGE_SYNC, 0x8000_001E);
    assert_eq!(reparse_tags::AF_UNIX, 0x8000_0023);
    assert_eq!(reparse_tags::LX_FIFO, 0x8000_0024);
    assert_eq!(reparse_tags::LX_CHR, 0x8000_0025);
    assert_eq!(reparse_tags::LX_BLK, 0x8000_0026);
    assert_eq!(reparse_tags::DFS, 0x8000_000A);
    assert_eq!(reparse_tags::DFSR, 0x8000_0012);
    assert_eq!(reparse_tags::WIM, 0x8000_0008);
    assert_eq!(reparse_tags::SIS, 0x8000_0007);
    assert_eq!(reparse_tags::GLOBAL_REPARSE, 0xA000_0019);
    assert_eq!(reparse_tags::WCI, 0x8000_0018);
    assert_eq!(reparse_tags::HSM, 0xC000_0004);
    assert_eq!(reparse_tags::DRIVE_EXTENDER, 0x8000_0005);
    assert_eq!(reparse_tags::HSM2, 0x8000_0006);
    assert_eq!(reparse_tags::CSV, 0x8000_0009);
    assert_eq!(reparse_tags::FILTER_MANAGER, 0x8000_000B);
    assert_eq!(reparse_tags::IIS_CACHE, 0xA000_0010);
    assert_eq!(reparse_tags::APPXSTRM, 0xC000_0014);
    assert_eq!(reparse_tags::FILE_PLACEHOLDER, 0x8000_0015);
    assert_eq!(reparse_tags::DFM, 0x8000_0016);
    assert_eq!(reparse_tags::WCI_1, 0x9000_1018);
    assert_eq!(reparse_tags::WCI_TOMBSTONE, 0xA000_001F);
    assert_eq!(reparse_tags::UNHANDLED, 0x8000_0020);
    assert_eq!(reparse_tags::ONEDRIVE, 0x8000_0021);
    assert_eq!(reparse_tags::PROJFS_TOMBSTONE, 0xA000_0022);
    assert_eq!(reparse_tags::STORAGE_SYNC_FOLDER, 0x9000_0027);
    assert_eq!(reparse_tags::WCI_LINK, 0xA000_0027);
    assert_eq!(reparse_tags::WCI_LINK_1, 0xA000_1027);
}

#[test]
fn test_symlink_flags_constants() {
    assert_eq!(symlink_flags::ABSOLUTE, 0x0000_0000);
    assert_eq!(symlink_flags::SYMLINK_FLAG_RELATIVE, 0x0000_0001);
}

#[test]
fn test_decode_utf16le_valid_ascii() {
    // "test" in UTF-16LE: t=0x74, e=0x65, s=0x73, t=0x74
    let bytes = [0x74, 0x00, 0x65, 0x00, 0x73, 0x00, 0x74, 0x00];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "test");
}

#[test]
fn test_decode_utf16le_empty() {
    let bytes: [u8; 0] = [];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "");
}

#[test]
fn test_decode_utf16le_unicode() {
    // "日本" (Japan) in UTF-16LE: 日=0x65E5, 本=0x672C
    let bytes = [0xE5, 0x65, 0x2C, 0x67];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "日本");
}

#[test]
fn test_decode_utf16le_odd_bytes_error() {
    // Odd number of bytes should fail
    let bytes = [0x74, 0x00, 0x65];
    let result = decode_utf16le(&bytes);
    assert!(result.is_err());
}

#[test]
fn test_decode_utf16le_path_like() {
    // "C:\test" in UTF-16LE
    let bytes = [
        0x43, 0x00, // C
        0x3A, 0x00, // :
        0x5C, 0x00, // \
        0x74, 0x00, // t
        0x65, 0x00, // e
        0x73, 0x00, // s
        0x74, 0x00, // t
    ];
    let result = decode_utf16le(&bytes).unwrap();
    assert_eq!(result, "C:\\test");
}

/// Helper: build an `NtfsReparsePoint` with the given tag and data.
fn make_reparse_point(tag: u32, data: &[u8]) -> NtfsReparsePoint {
    NtfsReparsePoint {
        tag,
        guid: None,
        data: {
            let mut av = ArrayVec::new();
            av.try_extend_from_slice(data).expect("test data too large");
            av
        },
    }
}

#[test]
fn test_lx_symlink_simple_path() {
    // Version 2, target = "/usr/bin/test"
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes()); // version
    data.extend_from_slice(b"/usr/bin/test");
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "/usr/bin/test");
    assert_eq!(lx.target_path_bytes(), b"/usr/bin/test");
}

#[test]
fn test_lx_symlink_relative_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(b"../lib/libfoo.so");
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "../lib/libfoo.so");
}

#[test]
fn test_lx_symlink_empty_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    // No path bytes after header
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "");
    assert_eq!(lx.target_path_bytes(), []);
}

#[test]
fn test_lx_symlink_wrong_tag() {
    let data = 2u32.to_le_bytes();
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::LX_SYMLINK && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_lx_symlink_truncated_header() {
    // Only 3 bytes — not enough for a 4-byte version field
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &[0x02, 0x00, 0x00]);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_lx_symlink_wrong_version() {
    let data = 1u32.to_le_bytes(); // version 1, not 2
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let err = rp.as_lx_symlink().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("version")
    ));
}

#[test]
fn test_lx_symlink_invalid_utf8() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&[0xFF, 0xFE, 0x80]); // invalid UTF-8
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    // Raw bytes are accessible
    assert_eq!(lx.target_path_bytes(), &[0xFF, 0xFE, 0x80]);
    // But decoding to str fails
    assert!(lx.target_path().is_err());
}

#[test]
fn test_lx_symlink_unicode_path() {
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice("/home/用户/文件".as_bytes());
    let rp = make_reparse_point(reparse_tags::LX_SYMLINK, &data);
    let lx = rp.as_lx_symlink().unwrap();
    assert_eq!(lx.target_path().unwrap(), "/home/用户/文件");
}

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
fn test_split_utf16le_three_strings() {
    // "A\0B\0C\0" in UTF-16LE
    let data = [
        0x41, 0x00, 0x00, 0x00, // "A" + null
        0x42, 0x00, 0x00, 0x00, // "B" + null
        0x43, 0x00, 0x00, 0x00, // "C" + null
    ];
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], &[0x41, 0x00]);
    assert_eq!(parts[1], &[0x42, 0x00]);
    assert_eq!(parts[2], &[0x43, 0x00]);
}

#[test]
fn test_split_utf16le_no_trailing_null() {
    // "A\0B" — second string has no null terminator
    let data = [
        0x41, 0x00, 0x00, 0x00, // "A" + null
        0x42, 0x00, // "B" without null
    ];
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], &[0x41, 0x00]);
    assert_eq!(parts[1], &[0x42, 0x00]);
}

#[test]
fn test_split_utf16le_empty() {
    let parts = split_utf16le_null_terminated(&[]).unwrap();
    assert_eq!(parts, [] as [&[u8]; 0]);
}

#[test]
fn test_split_utf16le_single_null() {
    // Just a null terminator — one empty string
    let data = [0x00, 0x00];
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0], []);
}

#[test]
fn test_split_utf16le_odd_length_error() {
    // Odd number of bytes — invalid UTF-16LE
    let data = [0x41, 0x00, 0x00];
    let err = split_utf16le_null_terminated(&data).unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("odd number of bytes")
    ));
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

/// Helper: build NFS reparse data with type and payload.
fn make_nfs_data(nfs_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&nfs_type.to_le_bytes());
    data.extend_from_slice(payload);
    data
}

#[test]
fn test_nfs_symbolic_link() {
    // Target = "/mnt/share" in UTF-16LE
    let target_utf16: Vec<u8> = "/mnt/share"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &target_utf16);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::SymbolicLink { .. }));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_LNK);
    assert_eq!(nfs.target_path().unwrap().unwrap(), "/mnt/share");
    assert_eq!(nfs.target_path_bytes().unwrap(), target_utf16.as_slice());
    assert!(nfs.major().is_none());
    assert!(nfs.minor().is_none());
}

#[test]
fn test_nfs_symbolic_link_empty_target() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::SymbolicLink { .. }));
    assert_eq!(nfs.target_path().unwrap().unwrap(), "");
    assert_eq!(nfs.target_path_bytes().unwrap(), []);
}

#[test]
fn test_nfs_symbolic_link_unicode_target() {
    // Target = "/home/用户" in UTF-16LE
    let target_utf16: Vec<u8> = "/home/用户"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &target_utf16);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert_eq!(nfs.target_path().unwrap().unwrap(), "/home/用户");
}

#[test]
fn test_nfs_character_device() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&5u32.to_le_bytes()); // major
    payload.extend_from_slice(&1u32.to_le_bytes()); // minor
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(
        nfs,
        NtfsNfsReparsePoint::CharacterDevice { major: 5, minor: 1 }
    ));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_CHR);
    assert_eq!(nfs.major(), Some(5));
    assert_eq!(nfs.minor(), Some(1));
    assert!(nfs.target_path().is_none());
    assert!(nfs.target_path_bytes().is_none());
}

#[test]
fn test_nfs_block_device() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&8u32.to_le_bytes()); // major
    payload.extend_from_slice(&0u32.to_le_bytes()); // minor
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_BLK, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(
        nfs,
        NtfsNfsReparsePoint::BlockDevice { major: 8, minor: 0 }
    ));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_BLK);
    assert_eq!(nfs.major(), Some(8));
    assert_eq!(nfs.minor(), Some(0));
}

#[test]
fn test_nfs_fifo() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_FIFO, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::Fifo));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_FIFO);
    assert!(nfs.target_path().is_none());
    assert!(nfs.major().is_none());
}

#[test]
fn test_nfs_socket() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_SOCK, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert!(matches!(nfs, NtfsNfsReparsePoint::Socket));
    assert_eq!(nfs.nfs_type(), nfs_types::NFS_SPECFILE_SOCK);
}

#[test]
fn test_nfs_wrong_tag() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_FIFO, &[]);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::NFS && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_nfs_truncated_header() {
    // Only 7 bytes — not enough for the 8-byte type field
    let rp = make_reparse_point(reparse_tags::NFS, &[0x00; 7]);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_unknown_type() {
    let data = make_nfs_data(0xDEAD_BEEF_CAFE_BABE, &[]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("unknown NFS")
    ));
}

#[test]
fn test_nfs_chr_truncated_device_data() {
    // Type field says CHR but only 4 bytes of device data (need 8)
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &[0x01, 0x00, 0x00, 0x00]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_blk_truncated_device_data() {
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_BLK, &[0x01, 0x00, 0x00, 0x00]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let err = rp.as_nfs_reparse_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_nfs_device_max_values() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    payload.extend_from_slice(&u32::MAX.to_le_bytes());
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();

    assert_eq!(nfs.major(), Some(u32::MAX));
    assert_eq!(nfs.minor(), Some(u32::MAX));
}

#[test]
fn test_nfs_symbolic_link_odd_byte_target() {
    // 3 bytes is not valid UTF-16LE — raw bytes are stored, decode fails
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_LNK, &[0x41, 0x00, 0x42]);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();
    assert_eq!(nfs.target_path_bytes().unwrap(), &[0x41, 0x00, 0x42]);
    let err = nfs.target_path().unwrap().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("odd number of bytes")
    ));
}

#[test]
fn test_nfs_chr_extra_trailing_data() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&5u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&[0xFF; 16]); // extra trailing data
    let data = make_nfs_data(nfs_types::NFS_SPECFILE_CHR, &payload);
    let rp = make_reparse_point(reparse_tags::NFS, &data);
    let nfs = rp.as_nfs_reparse_point().unwrap();
    assert_eq!(nfs.major(), Some(5));
    assert_eq!(nfs.minor(), Some(1));
}

#[test]
fn test_nfs_type_constants() {
    assert_eq!(nfs_types::NFS_SPECFILE_LNK, 0x0000_0000_014B_4E4C);
    assert_eq!(nfs_types::NFS_SPECFILE_CHR, 0x0000_0000_0052_4843);
    assert_eq!(nfs_types::NFS_SPECFILE_BLK, 0x0000_0000_004B_4C42);
    assert_eq!(nfs_types::NFS_SPECFILE_FIFO, 0x0000_0000_4F46_4946);
    assert_eq!(nfs_types::NFS_SPECFILE_SOCK, 0x0000_0000_4B43_4F53);
}

#[test]
fn test_roundtrip_known_tags() {
    let tags = [
        NtfsReparseTag::MountPoint,
        NtfsReparseTag::SymbolicLink,
        NtfsReparseTag::LxSymlink,
        NtfsReparseTag::GlobalReparse,
        NtfsReparseTag::Wof,
        NtfsReparseTag::Dedup,
        NtfsReparseTag::Nfs,
        NtfsReparseTag::AppExecLink,
        NtfsReparseTag::StorageSync,
        NtfsReparseTag::Dfs,
        NtfsReparseTag::Dfsr,
        NtfsReparseTag::Wim,
        NtfsReparseTag::Sis,
        NtfsReparseTag::Cloud,
        NtfsReparseTag::ProjFs,
        NtfsReparseTag::AfUnix,
        NtfsReparseTag::LxFifo,
        NtfsReparseTag::LxChr,
        NtfsReparseTag::LxBlk,
        NtfsReparseTag::Wci,
        NtfsReparseTag::Wci1,
        NtfsReparseTag::WciTombstone,
        NtfsReparseTag::WciLink,
        NtfsReparseTag::WciLink1,
        NtfsReparseTag::Hsm,
        NtfsReparseTag::DriveExtender,
        NtfsReparseTag::Hsm2,
        NtfsReparseTag::Csv,
        NtfsReparseTag::FilterManager,
        NtfsReparseTag::IisCache,
        NtfsReparseTag::Appxstrm,
        NtfsReparseTag::FilePlaceholder,
        NtfsReparseTag::Dfm,
        NtfsReparseTag::Unhandled,
        NtfsReparseTag::OneDrive,
        NtfsReparseTag::ProjFsTombstone,
        NtfsReparseTag::StorageSyncFolder,
    ];

    for tag in tags {
        let raw = tag.as_u32();
        let parsed = NtfsReparseTag::from_u32(raw);
        assert_eq!(tag, parsed, "Roundtrip failed for {tag:?}");
    }
}

/// Parses a reparse point through its real `from_bytes` constructor.
/// `tag` is the 4-byte tag; `data` is the reparse data after the
/// 8-byte common header. `reparse_data_length` is set to `data.len()`.
fn parse_reparse_point(tag: u32, data: &[u8]) -> NtfsReparsePoint {
    let mut buf = Vec::new();
    buf.extend_from_slice(&tag.to_le_bytes()); // reparse_tag (offset 0)
    buf.extend_from_slice(
        &u16::try_from(data.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // reparse_data_length (offset 4)
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved (offset 6)
    buf.extend_from_slice(data);
    NtfsReparsePoint::from_bytes(&buf, NtfsPosition::none()).expect("valid reparse point")
}

#[test]
fn test_reparse_point_is_microsoft_true() {
    // SYMLINK tag 0xA000_000C has the M bit (0x8000_0000) set.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 12]);
    assert!(rp.is_microsoft());
    assert_eq!(rp.tag(), reparse_tags::SYMLINK);
}

#[test]
fn test_reparse_point_is_microsoft_false() {
    // A third-party tag without the M bit. data_length < GUID_SIZE so
    // no GUID is consumed and parsing succeeds with empty data.
    let rp = parse_reparse_point(0x0000_0042, &[]);
    assert!(!rp.is_microsoft());
}

#[test]
fn test_reparse_point_is_name_surrogate_true() {
    // SYMLINK tag 0xA000_000C has the N bit (0x2000_0000) set.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 12]);
    assert!(rp.is_name_surrogate());
}

#[test]
fn test_reparse_point_is_name_surrogate_false() {
    // WOF tag 0x8000_0017 is Microsoft (M bit) but NOT a name surrogate
    // (N bit 0x2000_0000 clear). This distinguishes is_name_surrogate
    // from is_microsoft and pins the exact bit mask.
    let rp = parse_reparse_point(reparse_tags::WOF, &[]);
    assert!(rp.is_microsoft());
    assert!(!rp.is_name_surrogate());
}

#[test]
fn test_reparse_point_guid_present_for_third_party() {
    // Third-party tag (no M bit) with >= 16 bytes of data: the parser
    // consumes a GUID. Use a recognizable GUID byte pattern.
    let guid_bytes: [u8; GUID_SIZE] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10,
    ];
    let mut data = Vec::new();
    data.extend_from_slice(&guid_bytes); // GUID
    data.extend_from_slice(&[0xAA, 0xBB]); // trailing reparse data
    let rp = parse_reparse_point(0x0000_0042, &data);
    let guid = rp.guid().expect("third-party reparse point carries a GUID");
    // data1 is the first little-endian u32 of the GUID.
    assert_eq!(guid.data1(), 0x0403_0201);
    // The GUID is stripped from the remaining data.
    assert_eq!(rp.data(), &[0xAA, 0xBB]);
}

#[test]
fn test_reparse_point_guid_absent_for_microsoft() {
    // Microsoft reparse points never carry a GUID even with long data.
    let rp = parse_reparse_point(reparse_tags::SYMLINK, &[0u8; 32]);
    assert!(rp.guid().is_none());
    assert_eq!(rp.data().len(), 32);
}

/// Builds symbolic link reparse data: 12-byte header + path buffer.
/// Substitute name is placed at offset 0, print name after it.
fn symlink_data(substitute: &[u8], print: &[u8], relative: bool) -> Vec<u8> {
    let sub_off = 0u16;
    let sub_len = u16::try_from(substitute.len()).expect("test value fits u16");
    let print_off = u16::try_from(substitute.len()).expect("test value fits u16");
    let print_len = u16::try_from(print.len()).expect("test value fits u16");
    let flags: u32 = if relative {
        symlink_flags::SYMLINK_FLAG_RELATIVE
    } else {
        0
    };

    let mut data = Vec::new();
    data.extend_from_slice(&sub_off.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&sub_len.to_le_bytes()); // substitute_name_length
    data.extend_from_slice(&print_off.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&print_len.to_le_bytes()); // print_name_length
    data.extend_from_slice(&flags.to_le_bytes()); // flags
    data.extend_from_slice(substitute);
    data.extend_from_slice(print);
    data
}

#[test]
fn test_symbolic_link_absolute() {
    let substitute: Vec<u8> = r"\??\C:\target"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = r"C:\target"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = symlink_data(&substitute, &print, false);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();

    assert_eq!(sym.substitute_name_bytes(), &substitute[..]);
    assert_eq!(sym.print_name_bytes(), &print[..]);
    assert_eq!(sym.substitute_name().unwrap(), r"\??\C:\target");
    assert_eq!(sym.print_name().unwrap(), r"C:\target");
    assert!(!sym.is_relative());
}

#[test]
fn test_symbolic_link_relative() {
    let substitute: Vec<u8> = "..\\sibling"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = "sibling"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = symlink_data(&substitute, &print, true);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();

    assert!(sym.is_relative());
    assert_eq!(sym.substitute_name().unwrap(), "..\\sibling");
    assert_eq!(sym.print_name().unwrap(), "sibling");
}

#[test]
fn test_symbolic_link_nonzero_offsets() {
    // Place the substitute name after the print name in the buffer so
    // a nonzero substitute_name_offset is exercised. This pins the
    // `substitute_name_offset + substitute_name_length` arithmetic.
    let print: Vec<u8> = "P".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let substitute: Vec<u8> = "TARGET".encode_utf16().flat_map(u16::to_le_bytes).collect();

    let mut data = Vec::new();
    // substitute placed after print: offset = print.len()
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_length
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&print);
    data.extend_from_slice(&substitute);

    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "TARGET");
    assert_eq!(sym.print_name().unwrap(), "P");
}

#[test]
fn test_symbolic_link_wrong_tag() {
    let data = symlink_data(&[0, 0], &[0, 0], false);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::SYMLINK && actual == reparse_tags::MOUNT_POINT)
    );
}

#[test]
fn test_symbolic_link_truncated_header() {
    // 11 bytes < 12-byte symlink header.
    let rp = make_reparse_point(reparse_tags::SYMLINK, &[0u8; 11]);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_symbolic_link_substitute_beyond_buffer() {
    // substitute_name_length claims more bytes than the path buffer has.
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // substitute_name_length (too big)
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&[0u8; 4]); // only 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("substitute name extends")
    ));
}

#[test]
fn test_symbolic_link_print_beyond_buffer() {
    // print_name_offset + length exceeds the path buffer, but substitute
    // fits. This isolates the print-name bounds check from the substitute
    // check (distinguishing `print_name_end > path_buffer.len()`).
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&2u16.to_le_bytes()); // substitute_name_length (fits)
    data.extend_from_slice(&2u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // print_name_length (too big)
    data.extend_from_slice(&0u32.to_le_bytes()); // flags
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_symbolic_link().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("print name extends")
    ));
}

#[test]
fn test_symbolic_link_header_only_accepted() {
    // data.len() == SYMLINK_REPARSE_DATA_HEADER_SIZE (12): the `<` check is
    // false, so an empty-path symlink (both names zero-length at offset 0)
    // is accepted. A `< -> <=` mutant would reject len == 12.
    let data = symlink_data(&[], &[], false);
    assert_eq!(data.len(), SYMLINK_REPARSE_DATA_HEADER_SIZE);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "");
    assert_eq!(sym.print_name().unwrap(), "");
    assert_eq!(sym.substitute_name_bytes(), []);
}

#[test]
fn test_symbolic_link_exact_fit_boundary() {
    // print name occupies exactly the rest of the buffer: print_name_end
    // == path_buffer.len() must be accepted (boundary for `>` vs `>=`).
    let sub: Vec<u8> = "A".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let print: Vec<u8> = "BB".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let data = symlink_data(&sub, &print, false);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let sym = rp.as_symbolic_link().unwrap();
    assert_eq!(sym.substitute_name().unwrap(), "A");
    assert_eq!(sym.print_name().unwrap(), "BB");
}

/// Builds mount point reparse data: 8-byte header + path buffer.
fn mount_point_data(substitute: &[u8], print: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_offset
    data.extend_from_slice(
        &u16::try_from(print.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // print_name_length
    data.extend_from_slice(substitute);
    data.extend_from_slice(print);
    data
}

#[test]
fn test_mount_point_basic() {
    let substitute: Vec<u8> = r"\??\Volume{1}"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let print: Vec<u8> = r"D:\mount"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = mount_point_data(&substitute, &print);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();

    assert_eq!(mp.substitute_name_bytes(), &substitute[..]);
    assert_eq!(mp.print_name_bytes(), &print[..]);
    assert_eq!(mp.substitute_name().unwrap(), r"\??\Volume{1}");
    assert_eq!(mp.print_name().unwrap(), r"D:\mount");
}

#[test]
fn test_mount_point_nonzero_print_offset() {
    // print name placed after substitute; pins print_name_offset +
    // print_name_length arithmetic and substitute_name_end arithmetic.
    let substitute: Vec<u8> = "AB".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let print: Vec<u8> = "CDE".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let data = mount_point_data(&substitute, &print);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "AB");
    assert_eq!(mp.print_name().unwrap(), "CDE");
}

#[test]
fn test_mount_point_header_only_accepted() {
    // data.len() == MOUNT_POINT_REPARSE_DATA_HEADER_SIZE (8): the `<` check
    // is false, so an empty-path mount point is accepted. A `< -> <=`
    // mutant would reject len == 8.
    let data = mount_point_data(&[], &[]);
    assert_eq!(data.len(), MOUNT_POINT_REPARSE_DATA_HEADER_SIZE);
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "");
    assert_eq!(mp.print_name().unwrap(), "");
    assert_eq!(mp.substitute_name_bytes(), []);
}

#[test]
fn test_mount_point_substitute_exact_fit() {
    // substitute_name_end == path_buffer.len() exactly (substitute fills
    // the whole buffer, print is empty at offset 0). The original `>` is
    // false (accept); a `> -> >=` mutant at line 798 would reject the
    // exact-fit case. The successful parse kills `> -> >=`.
    let substitute: Vec<u8> = "FULL".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(
        &u16::try_from(substitute.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    ); // substitute_name_length
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length (empty)
    data.extend_from_slice(&substitute); // path buffer == substitute exactly
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let mp = rp.as_mount_point().unwrap();
    assert_eq!(mp.substitute_name().unwrap(), "FULL");
    assert_eq!(mp.print_name().unwrap(), "");
}

#[test]
fn test_mount_point_wrong_tag() {
    let data = mount_point_data(&[0, 0], &[0, 0]);
    let rp = make_reparse_point(reparse_tags::SYMLINK, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(
        matches!(err, NtfsError::ReparseTagMismatch { expected, actual, .. }
            if expected == reparse_tags::MOUNT_POINT && actual == reparse_tags::SYMLINK)
    );
}

#[test]
fn test_mount_point_truncated_header() {
    // 7 bytes < 8-byte mount point header.
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &[0u8; 7]);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("too small")
    ));
}

#[test]
fn test_mount_point_substitute_beyond_buffer() {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // substitute_name_length (too big)
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&0u16.to_le_bytes()); // print_name_length
    data.extend_from_slice(&[0u8; 4]); // only 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("substitute name extends")
    ));
}

#[test]
fn test_mount_point_print_beyond_buffer() {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // substitute_name_offset
    data.extend_from_slice(&2u16.to_le_bytes()); // substitute_name_length (fits)
    data.extend_from_slice(&2u16.to_le_bytes()); // print_name_offset
    data.extend_from_slice(&100u16.to_le_bytes()); // print_name_length (too big)
    data.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4 bytes of path buffer
    let rp = make_reparse_point(reparse_tags::MOUNT_POINT, &data);
    let err = rp.as_mount_point().unwrap_err();
    assert!(matches!(
        err,
        NtfsError::InvalidReparsePointData { reason, .. }
            if reason.contains("print name extends")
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

#[test]
fn test_split_utf16le_long_buffer_terminates() {
    // A multi-string buffer with explicit null terminators: asserts the
    // 2-byte-step loop walks the whole buffer and terminates promptly,
    // pinning the `i + 1 < data.len()` / `i += 2` index arithmetic.
    let mut data = Vec::new();
    for _ in 0..64 {
        data.extend_from_slice(&[0x41, 0x00, 0x00, 0x00]); // "A" + null
    }
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 64);
    for part in &parts {
        assert_eq!(*part, &[0x41, 0x00]);
    }
}

#[test]
fn test_split_utf16le_two_strings_offsets() {
    // "AB\0C\0": first string is 2 code units, splitting at byte index 4.
    // Pins start = i + 2 and the index walk position exactly.
    let data = [
        0x41, 0x00, 0x42, 0x00, 0x00, 0x00, // "AB" + null
        0x43, 0x00, 0x00, 0x00, // "C" + null
    ];
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], &[0x41, 0x00, 0x42, 0x00]);
    assert_eq!(parts[1], &[0x43, 0x00]);
}

#[test]
fn test_split_utf16le_high_byte_not_a_terminator() {
    // A single code unit U+0100 = bytes [0x00, 0x01]: the low byte is 0 but
    // the high byte is not, so it is NOT a U+0000 terminator. The genuine
    // check requires BOTH data[i] == 0 AND data[i + 1] == 0. A `data[i + 1]
    // -> data[i * 1]` (= data[i]) mutation would test data[i] twice, see
    // `0 == 0 && 0 == 0`, and wrongly split here. Asserting a single
    // non-empty string kills the `i + 1 -> i * 1` index mutation (1278).
    let data = [0x00, 0x01, 0x42, 0x00]; // U+0100 then 'B'
    let parts = split_utf16le_null_terminated(&data).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0], &[0x00, 0x01, 0x42, 0x00]);
}
