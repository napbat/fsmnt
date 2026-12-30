//! The sizes of the on-disk structures.

use super::*;

#[test]
fn test_structure_sizes() {
    assert_eq!(size_of::<BootSectorHeader>(), 11);
    assert_eq!(size_of::<DosBpb>(), 25);
    assert_eq!(size_of::<Fat16Ebpb>(), 26);
    assert_eq!(size_of::<Fat32Ebpb>(), 54);
    assert_eq!(size_of::<NtfsEbpb>(), 48);
    assert_eq!(size_of::<ExFatBootSector>(), 512);
    assert_eq!(size_of::<Fat32FsInfo>(), 512);

    // Verify complete boot sector layouts
    assert_eq!(size_of::<Fat16BootSector>(), 512);
    assert_eq!(size_of::<Fat32BootSector>(), 512);
    assert_eq!(size_of::<NtfsBootSector>(), 512);
}
