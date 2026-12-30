//! The reparse tags and their flag bits.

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
