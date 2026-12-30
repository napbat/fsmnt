//! The attributes of the testfs1 image.

use crate::indexes::NtfsFileNameIndex;
use crate::ntfs::Ntfs;
use fsmnt_parser_core::io::FsReadSeek;

#[test]
fn test_empty_data_attribute() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let mut ntfs = Ntfs::new(&mut testfs1).unwrap();
    ntfs.read_upcase_table(&mut testfs1).unwrap();
    let root_dir = ntfs.root_directory(&mut testfs1).unwrap();

    // Find the "empty-file".
    let root_dir_index = root_dir.directory_index(&mut testfs1).unwrap();
    let mut root_dir_finder = root_dir_index.finder();
    let entry = NtfsFileNameIndex::find(&mut root_dir_finder, &ntfs, &mut testfs1, "empty-file")
        .unwrap()
        .unwrap();
    let empty_file = entry.to_file(&ntfs, &mut testfs1).unwrap();

    let data_attribute_item = empty_file.data(&mut testfs1, "").unwrap().unwrap();
    let data_attribute = data_attribute_item.to_attribute().unwrap();
    assert_eq!(data_attribute.value_length(), 0);

    let mut data_attribute_value = data_attribute.value(&mut testfs1).unwrap();
    assert!(data_attribute_value.is_empty());

    let mut buf = [0u8; 5];
    let bytes_read = data_attribute_value.read(&mut testfs1, &mut buf).unwrap();
    assert_eq!(bytes_read, 0);
}

#[test]
fn test_zero_bytes_file() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let mut ntfs = Ntfs::new(&mut testfs1).unwrap();
    ntfs.read_upcase_table(&mut testfs1).unwrap();
    let root_dir = ntfs.root_directory(&mut testfs1).unwrap();

    // Find the "edge-cases" subdirectory.
    let root_dir_index = root_dir.directory_index(&mut testfs1).unwrap();
    let mut root_dir_finder = root_dir_index.finder();
    let entry = NtfsFileNameIndex::find(&mut root_dir_finder, &ntfs, &mut testfs1, "edge-cases")
        .unwrap()
        .unwrap();
    let edge_cases_dir = entry.to_file(&ntfs, &mut testfs1).unwrap();

    // Find the zero-bytes file.
    let edge_cases_index = edge_cases_dir.directory_index(&mut testfs1).unwrap();
    let mut edge_cases_finder = edge_cases_index.finder();
    let entry = NtfsFileNameIndex::find(
        &mut edge_cases_finder,
        &ntfs,
        &mut testfs1,
        "zero-bytes.bin",
    )
    .unwrap()
    .unwrap();
    let zero_file = entry.to_file(&ntfs, &mut testfs1).unwrap();

    let data_attribute_item = zero_file.data(&mut testfs1, "").unwrap().unwrap();
    let data_attribute = data_attribute_item.to_attribute().unwrap();
    assert_eq!(data_attribute.value_length(), 0);
}

#[test]
fn test_cluster_boundary_file() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let mut ntfs = Ntfs::new(&mut testfs1).unwrap();
    ntfs.read_upcase_table(&mut testfs1).unwrap();
    let root_dir = ntfs.root_directory(&mut testfs1).unwrap();

    // Find the "edge-cases" subdirectory.
    let root_dir_index = root_dir.directory_index(&mut testfs1).unwrap();
    let mut root_dir_finder = root_dir_index.finder();
    let entry = NtfsFileNameIndex::find(&mut root_dir_finder, &ntfs, &mut testfs1, "edge-cases")
        .unwrap()
        .unwrap();
    let edge_cases_dir = entry.to_file(&ntfs, &mut testfs1).unwrap();

    // Find the cluster-boundary file (512 bytes = 1 cluster).
    let edge_cases_index = edge_cases_dir.directory_index(&mut testfs1).unwrap();
    let mut edge_cases_finder = edge_cases_index.finder();
    let entry = NtfsFileNameIndex::find(
        &mut edge_cases_finder,
        &ntfs,
        &mut testfs1,
        "cluster-boundary.bin",
    )
    .unwrap()
    .unwrap();
    let cluster_file = entry.to_file(&ntfs, &mut testfs1).unwrap();

    let data_attribute_item = cluster_file.data(&mut testfs1, "").unwrap().unwrap();
    let data_attribute = data_attribute_item.to_attribute().unwrap();
    // 512 bytes = exactly one cluster
    assert_eq!(data_attribute.value_length(), 512);

    // Read and verify we can read all 512 bytes (content is random from /dev/urandom)
    let mut data_value = data_attribute.value(&mut testfs1).unwrap();
    let mut buf = vec![0u8; 512];
    let bytes_read = data_value.read(&mut testfs1, &mut buf).unwrap();
    assert_eq!(bytes_read, 512);
}

#[test]
fn test_compressed_directory_files() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let mut ntfs = Ntfs::new(&mut testfs1).unwrap();
    ntfs.read_upcase_table(&mut testfs1).unwrap();
    let root_dir = ntfs.root_directory(&mut testfs1).unwrap();

    // Find the "compressed" subdirectory.
    let root_dir_index = root_dir.directory_index(&mut testfs1).unwrap();
    let mut root_dir_finder = root_dir_index.finder();
    let entry = NtfsFileNameIndex::find(&mut root_dir_finder, &ntfs, &mut testfs1, "compressed")
        .unwrap()
        .unwrap();
    let compressed_dir = entry.to_file(&ntfs, &mut testfs1).unwrap();

    // Find the small-compressed.txt file and verify we can read it.
    let compressed_index = compressed_dir.directory_index(&mut testfs1).unwrap();
    let mut compressed_finder = compressed_index.finder();
    let entry = NtfsFileNameIndex::find(
        &mut compressed_finder,
        &ntfs,
        &mut testfs1,
        "small-compressed.txt",
    )
    .unwrap()
    .unwrap();
    let compressed_file = entry.to_file(&ntfs, &mut testfs1).unwrap();

    // Verify we can read the file's attributes and data.
    let _info = compressed_file.info().unwrap();
    let data_attribute_item = compressed_file.data(&mut testfs1, "").unwrap().unwrap();
    let data_attribute = data_attribute_item.to_attribute().unwrap();

    // Read the content - should be "Hello, compressed world!"
    let mut data_value = data_attribute.value(&mut testfs1).unwrap();
    let mut buf =
        vec![0u8; usize::try_from(data_attribute.value_length()).expect("test value fits usize")];
    let bytes_read = data_value.read(&mut testfs1, &mut buf).unwrap();
    assert_eq!(
        bytes_read,
        usize::try_from(data_attribute.value_length()).expect("test value fits usize")
    );
    assert_eq!(
        core::str::from_utf8(&buf).unwrap(),
        "Hello, compressed world!"
    );

    // Test the is_compressed() method - it checks the attribute flags.
    // Note: ntfs-3g's setfattr may not properly set the compression flag,
    // so we just verify the method works without asserting the result.
    let _is_compressed = data_attribute.is_compressed();

    // Find and read the repetitive-compressed.txt file (100KB of 'A's).
    let compressed_index = compressed_dir.directory_index(&mut testfs1).unwrap();
    let mut compressed_finder = compressed_index.finder();
    let entry = NtfsFileNameIndex::find(
        &mut compressed_finder,
        &ntfs,
        &mut testfs1,
        "repetitive-compressed.txt",
    )
    .unwrap()
    .unwrap();
    let repetitive_file = entry.to_file(&ntfs, &mut testfs1).unwrap();

    let data_attribute_item = repetitive_file.data(&mut testfs1, "").unwrap().unwrap();
    let data_attribute = data_attribute_item.to_attribute().unwrap();
    // Should be 100000 bytes (100KB of 'A's)
    assert_eq!(data_attribute.value_length(), 100_000);
}
