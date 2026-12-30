//! `NtfsEbpb`.

use super::*;

#[test]
fn test_ntfs_cluster_size_decode() {
    let cluster_size = 4096u32;

    // Positive value: multiply by cluster size
    assert_eq!(NtfsEbpb::decode_cluster_size_field(1, cluster_size), 4096);
    assert_eq!(NtfsEbpb::decode_cluster_size_field(2, cluster_size), 8192);

    // Negative value: 2^(-value) bytes
    // -10 (0xF6 as i8) = 2^10 = 1024
    assert_eq!(NtfsEbpb::decode_cluster_size_field(-10, cluster_size), 1024);
    // -12 (0xF4 as i8) = 2^12 = 4096
    assert_eq!(NtfsEbpb::decode_cluster_size_field(-12, cluster_size), 4096);
}

#[test]
fn test_ntfs_ebpb_mft_record_size() {
    let mut ebpb_data = [0u8; 48];
    // clusters_per_mft_record at offset 0x40 - 0x24 = 0x1C (28)
    ebpb_data[28] = 0xF6u8; // -10 as i8 = 1024 bytes

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.mft_record_size(4096), 1024);
}

#[test]
fn test_ntfs_ebpb_index_buffer_size() {
    let mut ebpb_data = [0u8; 48];
    // clusters_per_index_buffer at offset 0x44 - 0x24 = 0x20 (32)
    ebpb_data[32] = 0xF4u8; // -12 as i8 = 4096 bytes

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.index_buffer_size(4096), 4096);
}

#[test]
fn test_ntfs_ebpb_positive_cluster_values() {
    let mut ebpb_data = [0u8; 48];
    // Test with positive cluster counts
    ebpb_data[28] = 2; // 2 clusters per MFT record
    ebpb_data[32] = 4; // 4 clusters per index buffer

    let ebpb = NtfsEbpb::ref_from_bytes(&ebpb_data).unwrap();
    assert_eq!(ebpb.mft_record_size(4096), 8192); // 2 * 4096
    assert_eq!(ebpb.index_buffer_size(4096), 16384); // 4 * 4096
}
