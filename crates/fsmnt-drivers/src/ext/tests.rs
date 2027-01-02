//! Tests of the conversions of the ext adapter.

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
    assert!(matches!(ExtError::NotFound.at("/foo"), FsError::NotFound(p) if p == "/foo"));
    assert!(matches!(
        ExtError::NotADirectory { inode: 42 }.at("/foo"),
        FsError::NotADirectory(_)
    ));
    assert!(matches!(
        ExtError::IsADirectory { inode: 7 }.at("/foo"),
        FsError::NotAFile(_)
    ));
    let FsError::Format(error) = ExtError::JournalExpectedButAbsent.at("/") else {
        panic!("the error of the parser must stay");
    };
    assert!(matches!(
        error.downcast_ref(),
        Some(ExtError::JournalExpectedButAbsent)
    ));
}

#[test]
fn an_encrypted_file_needs_a_key() {
    let missing = ExtError::MissingFscryptKey {
        inode: 123,
        policy_kind: "V1".into(),
        key_ref: "aabbccddeeff0011".into(),
    };
    let FsError::KeyRequired(error) = missing.at("/foo") else {
        panic!("a missing key must have its own variant");
    };
    assert_eq!(
        error.downcast_ref(),
        Some(&MissingFscryptKey {
            inode: 123,
            key: FscryptKeyRef::Descriptor([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]),
        })
    );
    assert!(matches!(
        ExtError::EncryptedInode { inode: 123 }.at("/foo"),
        FsError::KeyRequired(_)
    ));
}

#[test]
fn a_bad_key_is_named_by_position() {
    let error = ExtOpenError::FscryptKey {
        position: 2,
        source: ExtError::InvalidFscryptPolicy {
            inode: 0,
            reason: "too short",
        },
    };
    // The inode of the parser error has no meaning here.
    assert_eq!(alloc::format!("{error}"), "fscrypt key #2: too short");
}
