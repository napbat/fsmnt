//! Integration tests of the public API over the ext2, ext3 and ext4 images of `testdata/`.

mod checksums;
mod edge_cases;
mod fast_commit_replay;
mod feature_gating;
mod file_read;
mod fixtures_smoke;
mod inline_data;
mod inode;
mod inode_guards;
mod journal_recovery;
mod lookup;
mod meta_bg;
mod open;
mod open_lenient;
mod orphan_recovery;
mod quota;
mod support;
mod symlinks;
mod timestamp_convert;
mod timestamps;
mod traverse;
mod xattr;
