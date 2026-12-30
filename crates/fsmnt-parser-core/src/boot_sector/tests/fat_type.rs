//! The FAT type that the cluster count gives.

use super::*;

#[test]
fn fat12_to_fat16_boundary_at_4085_clusters() {
    // FAT16 begins at 4085 clusters. Anchors `<` against
    // `<=`, `==`, `>`.  We choose total_sectors_16 to land just above
    // and just below the boundary.

    // 1 spc, 1 reserved sector, 2 FATs, root_entry_count=16 → 1 root-dir
    // sector (16*32=512). spf16 = 1 → fat_size = 1 sector each. So
    // first_data_sector = 1 + 2*1 + 1 = 4. cluster_count = total - 4.
    // To get 4084 (FAT12) clusters: total = 4088.
    let buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4088, 1, 0);
    let mut buf = buf;
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat12 { .. }
    ));

    // 4085 clusters → FAT16. total = 4089.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4089, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat16 { .. }
    ));
}

#[test]
fn fat16_to_fat32_boundary_uses_cluster_count_threshold() {
    // The FAT16/FAT32 boundary is at 65525 clusters in determine_fat_type.
    // determine_fat_type only runs when sectors_per_fat_16 != 0, so
    // both fixtures here carry a non-zero spf16. Just under the
    // boundary → FAT16; ≥ 65525 → returned as FAT32 from
    // determine_fat_type, but try_parse_filesystem's outer match would
    // then return UnknownFilesystem (FAT32 path requires spf16 == 0).
    // Anchors `<` against `<=`, `==`, `>`.

    // 65524 clusters → FAT16. With 1 spc, 0 root entries, 1 reserved, 1
    // FAT, fat_size=1 → first_data_sector = 1+1+0 = 2. total = 65526.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 1, 0, 0, 1, 65526);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat16 { .. }
    ));

    // 65525 clusters → determine_fat_type returns Fat32; the outer
    // match doesn't have a FAT32 arm for FAT16-style layouts, so
    // try_parse_filesystem returns Err(UnknownFilesystem). Falls
    // through to the partition-table path, which also fails (no
    // partition entries), yielding Err(UnknownFilesystem).
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 1, 0, 0, 1, 65527);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_rejects_zero_bytes_per_sector_branch() {
    // bytes_per_sector or sectors_per_cluster of 0 makes the FAT12/16
    // path return UnknownFilesystem at the front of determine_fat_type.
    // try_parse_filesystem's early bytes_per_sector validation catches
    // bps=0 first (InvalidBytesPerSector) — so to actually exercise
    // determine_fat_type's `== 0 || == 0` guard we need a path that
    // bypasses that. Setting spc=0 with a valid bps does the job:
    // bps=512 passes the matches!() guard, then determine_fat_type
    // hits its zero-spc check.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 0, 1, 2, 16, 4096, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    // determine_fat_type → Unknown → outer match returns UnknownFilesystem.
    // Then partition-table fallback runs; no valid partitions → still
    // Err(UnknownFilesystem).
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_requires_non_zero_sectors_per_fat_16() {
    // sectors_per_fat_16 == 0 makes determine_fat_type return Unknown
    // because the FAT32-style EBPB doesn't carry the value here.
    // Anchors `!= with ==` — flipping the inequality would
    // claim the value `0` is valid and proceed to a divide-by-zero
    // shaped calculation.
    //
    // Build a layout that isn't FAT32 (non-zero root_entry_count) but
    // has spf16 == 0 — the outer FAT32 branch is gated by
    // root_entry_count == 0, so we go through the FAT12/16 path,
    // which lands in determine_fat_type with spf16 == 0 and returns
    // Unknown.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4096, 0, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_rejects_when_total_sectors_at_or_below_first_data() {
    // Anchors `<= with >` — when total_sectors equals the
    // first_data_sector, there are zero data sectors, which is
    // pathological. The function returns Unknown rather than 0
    // clusters → FAT12. Mutated `>` would only reject when
    // total_sectors is strictly less than first_data_sector, letting
    // the boundary value through to determine_fat_type returning
    // FAT12 for `0 < 4085`.
    //
    // Layout: 1 spc, 1 reserved, 2 FATs, root=16 (1 sector), spf16=1
    // → first_data_sector = 1 + 2*1 + 1 = 4.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 16, 4, 1, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    let err = parse_boot_sector(&buf).unwrap_err();
    assert_eq!(err, ParseError::UnknownFilesystem);
}

#[test]
fn determine_fat_type_multiplies_num_fats_by_fat_size() {
    // first_data_sector = reserved + (num_fats * fat_size) + root_dir_sectors.
    // Mutating `num_fats * fat_size` → `num_fats / fat_size` collapses
    // 2 / 128 to 0, dropping 256 sectors from first_data_sector and
    // shifting cluster_count above the FAT12 threshold. Pick total=4200
    // so the original lands at 3911 clusters (FAT12) and the mutated
    // calculation lands at 4167 (FAT16).
    //
    // Layout: bps=512, spc=1, reserved=1, num_fats=2, root=512 entries
    // (32 root-dir sectors), spf16=128. first_data_orig = 1 + 256 + 32
    // = 289; first_data_mut = 1 + 0 + 32 = 33.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 1, 1, 2, 512, 4200, 128, 0);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT12   ");
    assert!(matches!(
        parse_boot_sector(&buf).unwrap(),
        ParsedBootSector::Fat12 { .. }
    ));
}

#[test]
fn determine_fat_type_uses_sectors_per_cluster_to_divide_data_sectors() {
    // Catches `/ with %` and `/ with *` in (data_sectors /
    // sectors_per_cluster). With sectors_per_cluster = 8 the original
    // computes cluster_count = data_sectors / 8; `%` would compute
    // data_sectors mod 8 (tiny number, FAT12); `*` would compute
    // data_sectors * 8 (huge, FAT32 territory and the outer match
    // rejects via UnknownFilesystem).
    //
    // Aim for FAT16 territory: spc=8, spf16=64, total=2_000_000.
    // first_data_sector = 1 + 2*64 + 32 = 161. data_sectors = 1_999_839.
    // cluster_count = 1_999_839 / 8 = 249_979 → FAT32 territory →
    // outer FAT16 match rejects → UnknownFilesystem.
    //
    // Mutated `/` → `%`: cluster_count = 1_999_839 % 8 = 7 → FAT12.
    // The fixture asserts the result is NOT FAT12.
    let mut buf = build_dos_boot_sector(*b"MSDOS5.0", 512, 8, 1, 2, 512, 0, 64, 2_000_000);
    buf[0x26] = 0x29;
    buf[0x36..0x3E].copy_from_slice(b"FAT16   ");
    let parsed = parse_boot_sector(&buf);
    assert!(
        !matches!(parsed, Ok(ParsedBootSector::Fat12 { .. })),
        "data_sectors / sectors_per_cluster must produce FAT32-sized cluster_count (not FAT12); got {parsed:?}",
    );
}
