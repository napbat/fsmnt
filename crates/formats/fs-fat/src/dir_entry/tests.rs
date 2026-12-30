//! Tests of the directory entries.

mod attributes;
mod entry;
mod entry_data;
mod iteration;
mod long_names;
mod name_matching;

use super::*;

/// Build a `FatDirEntry` with a non-trivial set of fields so every
/// getter can be asserted against a specific value.
#[expect(
    clippy::too_many_arguments,
    reason = "test helper mirrors DirFileEntryData layout"
)]
fn build_dir_entry(
    name: &[u8; SFN_SIZE],
    attributes: u8,
    nt_reserved: u8,
    first_cluster_hi: u16,
    first_cluster_lo: u16,
    file_size: u32,
    create_date: u16,
    create_time: u16,
    create_tenths: u8,
    modify_date: u16,
    modify_time: u16,
    access_date: u16,
) -> FatDirEntry {
    let data = DirFileEntryData {
        name: *name,
        attributes,
        nt_reserved,
        create_time_tenths: create_tenths,
        create_time: U16::new(create_time),
        create_date: U16::new(create_date),
        access_date: U16::new(access_date),
        first_cluster_high: U16::new(first_cluster_hi),
        modify_time: U16::new(modify_time),
        modify_date: U16::new(modify_date),
        first_cluster_low: U16::new(first_cluster_lo),
        file_size: U32::new(file_size),
    };
    FatDirEntry::new(data)
}
