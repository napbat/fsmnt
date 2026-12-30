//! Regression tests for the inputs that crashed the NTFS fuzz targets.
//!
//! Each module repeats the steps of one fuzz target on the inputs in
//! `tests/crashes/<target>/`.

mod attribute_list;
mod file_attributes;
mod root_dir;
#[cfg(feature = "arbitrary")]
mod security;
mod usn_record;
