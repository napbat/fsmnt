use super::*;

#[test]
fn timestamp_zero_is_the_unix_epoch_not_unset() {
    let dt = ts_to_utc(ExtTimestamp {
        seconds: 0,
        nanoseconds: 0,
    })
    .expect("epoch is a valid ext timestamp");
    assert_eq!(dt.timestamp(), 0);
}

#[test]
fn timestamp_out_of_range_maps_to_none() {
    assert!(
        ts_to_utc(ExtTimestamp {
            seconds: 0,
            nanoseconds: 2_000_000_000,
        })
        .is_none()
    );
}

#[test]
fn error_mapping_preserves_semantic_variants() {
    assert!(matches!(
        map_ext_error(ExtError::NotFound, "/foo"),
        FsError::NotFound(p) if p == "/foo"
    ));
    assert!(matches!(
        map_ext_error(ExtError::NotADirectory { inode: 42 }, "/foo"),
        FsError::NotADirectory(_)
    ));
    assert!(matches!(
        map_ext_error(ExtError::IsADirectory { inode: 7 }, "/foo"),
        FsError::NotAFile(_)
    ));
    assert!(matches!(
        map_ext_error(ExtError::EncryptedInode { inode: 123 }, "/foo"),
        FsError::Filesystem(msg) if msg.contains("123") && msg.contains("encrypted")
    ));
    assert!(matches!(
        map_ext_error(ExtError::JournalExpectedButAbsent, "<open>"),
        FsError::Filesystem(msg) if msg.contains("no journal is available")
    ));
}
