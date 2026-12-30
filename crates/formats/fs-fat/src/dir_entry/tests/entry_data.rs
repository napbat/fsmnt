//! The raw `DirFileEntryData` record.

use super::*;

fn create_test_dir_entry(name: &[u8; SFN_SIZE], attributes: u8) -> DirFileEntryData {
    DirFileEntryData {
        name: *name,
        attributes,
        nt_reserved: 0,
        create_time_tenths: 0,
        create_time: U16::new(0),
        create_date: U16::new(0),
        access_date: U16::new(0),
        first_cluster_high: U16::new(0),
        modify_time: U16::new(0),
        modify_date: U16::new(0),
        first_cluster_low: U16::new(0),
        file_size: U32::new(0),
    }
}

#[test]
fn test_dir_entry_is_end() {
    let mut name = *b"           ";
    name[0] = DIR_ENTRY_END;
    let entry = create_test_dir_entry(&name, 0);
    assert!(entry.is_end());

    let normal_entry = create_test_dir_entry(b"TEST       ", 0);
    assert!(!normal_entry.is_end());
}

#[test]
fn test_dir_entry_is_deleted() {
    let mut name = *b"           ";
    name[0] = DIR_ENTRY_DELETED;
    let entry = create_test_dir_entry(&name, 0);
    assert!(entry.is_deleted());

    let normal_entry = create_test_dir_entry(b"TEST       ", 0);
    assert!(!normal_entry.is_deleted());
}

#[test]
fn test_dir_entry_is_lfn() {
    let entry = create_test_dir_entry(b"           ", FatAttributes::LFN.bits());
    assert!(entry.is_lfn());

    let normal_entry = create_test_dir_entry(b"TEST       ", 0);
    assert!(!normal_entry.is_lfn());

    // Partial LFN attributes should not be LFN
    let partial = create_test_dir_entry(b"           ", FatAttributes::READ_ONLY.bits());
    assert!(!partial.is_lfn());
}

#[test]
fn test_dir_entry_is_dot_or_dotdot() {
    let dot = create_test_dir_entry(b".          ", FatAttributes::DIRECTORY.bits());
    assert!(dot.is_dot_or_dotdot());

    let dotdot = create_test_dir_entry(b"..         ", FatAttributes::DIRECTORY.bits());
    assert!(dotdot.is_dot_or_dotdot());

    let regular = create_test_dir_entry(b"MYDIR      ", FatAttributes::DIRECTORY.bits());
    assert!(!regular.is_dot_or_dotdot());

    let dot_file = create_test_dir_entry(b".HIDDEN    ", 0);
    assert!(!dot_file.is_dot_or_dotdot());
}

#[test]
fn test_dir_entry_is_directory() {
    let dir_entry = create_test_dir_entry(b"MYDIR      ", FatAttributes::DIRECTORY.bits());
    assert!(dir_entry.is_directory());

    let file_entry = create_test_dir_entry(b"MYFILE  TXT", 0);
    assert!(!file_entry.is_directory());

    // Directory with other attributes
    let combo = create_test_dir_entry(
        b"SYSDIR     ",
        FatAttributes::DIRECTORY.bits() | FatAttributes::SYSTEM.bits(),
    );
    assert!(combo.is_directory());
}

#[test]
fn test_dir_entry_is_volume_id() {
    let vol_entry = create_test_dir_entry(b"VOLUME     ", FatAttributes::VOLUME_ID.bits());
    assert!(vol_entry.is_volume_id());

    let normal_entry = create_test_dir_entry(b"TEST       ", 0);
    assert!(!normal_entry.is_volume_id());

    // LFN entries have VOLUME_ID set but should not be considered volume labels
    let lfn_entry = create_test_dir_entry(b"           ", FatAttributes::LFN.bits());
    assert!(!lfn_entry.is_volume_id());
}

#[test]
fn test_dir_entry_first_cluster() {
    let mut entry = create_test_dir_entry(b"TEST       ", 0);
    entry.first_cluster_high = U16::new(0x0001);
    entry.first_cluster_low = U16::new(0x2345);

    assert_eq!(entry.first_cluster(), 0x0001_2345);
}

#[test]
fn test_dir_entry_first_cluster_fat16() {
    // FAT16 only uses the low word
    let mut entry = create_test_dir_entry(b"TEST       ", 0);
    entry.first_cluster_high = U16::new(0x0000);
    entry.first_cluster_low = U16::new(0x00FF);

    assert_eq!(entry.first_cluster(), 0x0000_00FF);
}

#[test]
fn test_dir_entry_file_size() {
    let mut entry = create_test_dir_entry(b"TEST    TXT", 0);
    entry.file_size = U32::new(12_345);
    assert_eq!(entry.file_size(), 12_345);

    entry.file_size = U32::new(0xFFFF_FFFF);
    assert_eq!(entry.file_size(), 0xFFFF_FFFF);
}

#[test]
fn test_dir_entry_attributes() {
    let entry = create_test_dir_entry(
        b"TEST       ",
        FatAttributes::READ_ONLY.bits() | FatAttributes::ARCHIVE.bits(),
    );
    let attrs = entry.attributes();
    assert!(attrs.contains(FatAttributes::READ_ONLY));
    assert!(attrs.contains(FatAttributes::ARCHIVE));
    assert!(!attrs.contains(FatAttributes::HIDDEN));
}

#[test]
fn test_constants() {
    assert_eq!(DIR_ENTRY_SIZE, 32);
    assert_eq!(DIR_ENTRY_DELETED, 0xE5);
    assert_eq!(DIR_ENTRY_END, 0x00);
    assert_eq!(SFN_SIZE, 11);
    assert_eq!(LFN_PART_LEN, 13);
    assert_eq!(LFN_MAX_ENTRIES, 20);
    assert_eq!(LFN_MAX_LEN, 260);
    assert_eq!(LFN_SEQ_MASK, 0x1F);
    assert_eq!(LFN_LAST_ENTRY, 0x40);
}

#[test]
fn dot_entry_detection_rejects_dot_followed_by_non_dot_non_space() {
    // Original: name[0]=='.' && (name[1]==' ' || (name[1]=='.' && name[2]==' '))
    // Mutating the outer `&&` to `||` would mark every entry with
    // " " or ".." at position [1] as dot-or-dotdot regardless of
    // name[0]. The first-byte 'X' case rules that mutation out.
    let xspace = create_test_dir_entry(b"X..        ", 0);
    assert!(!xspace.is_dot_or_dotdot());

    // ".X..       " — starts with '.' but name[1]='X' (not space
    // and not '.'); must NOT be detected as dot-or-dotdot.
    let dot_x = create_test_dir_entry(b".X         ", 0);
    assert!(!dot_x.is_dot_or_dotdot());

    // "..X        " — starts with ".." but name[2]='X' (not space).
    // Must NOT be detected.
    let dotdot_x = create_test_dir_entry(b"..X        ", 0);
    assert!(!dotdot_x.is_dot_or_dotdot());

    // Sanity: the two canonical cases still match.
    let dot = create_test_dir_entry(b".          ", 0);
    assert!(dot.is_dot_or_dotdot());
    let dotdot = create_test_dir_entry(b"..         ", 0);
    assert!(dotdot.is_dot_or_dotdot());
}
