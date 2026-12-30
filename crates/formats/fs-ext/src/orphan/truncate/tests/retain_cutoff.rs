//! The first logical cluster that a truncate frees.

use super::*;

#[test]
fn retain_cutoff_zero_size_retains_nothing() {
    assert_eq!(retain_cutoff_logical_cluster(0, 4096), 0);
}

#[test]
fn retain_cutoff_one_byte_retains_one_cluster() {
    assert_eq!(retain_cutoff_logical_cluster(1, 4096), 1);
}

#[test]
fn retain_cutoff_exactly_one_cluster_size_retains_one_cluster() {
    assert_eq!(retain_cutoff_logical_cluster(4096, 4096), 1);
}

#[test]
fn retain_cutoff_one_byte_past_cluster_retains_two() {
    assert_eq!(retain_cutoff_logical_cluster(4097, 4096), 2);
}

#[test]
fn retain_cutoff_bigalloc_16k_cluster() {
    assert_eq!(retain_cutoff_logical_cluster(1, 16384), 1);
    assert_eq!(retain_cutoff_logical_cluster(16384, 16384), 1);
    assert_eq!(retain_cutoff_logical_cluster(16385, 16384), 2);
}
