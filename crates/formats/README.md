# formats

Home of filesystem-format parser crates (NTFS, FAT32, ext, APFS, Btrfs,
F2FS, QNX6, …).

Each crate in this directory parses one on-disk format and exposes a portable
parser API. The parsers depend on the first-party, `no_std`-capable
`fsmnt-parser-core` foundation; they do not depend on the std-based mount
interfaces.

Two crates here are shared layers rather than parsers, because the formats
themselves share them: `nt-compression` (NTFS/WOF/CAB compression) and
`linux-fscrypt` (the kernel's file-based encryption, which lives above the
filesystem drivers and is wired up identically by ext4, f2fs, UBIFS, and
Ceph — `fs-ext` and `fs-f2fs` contribute only the glue).

`linux-md`, `linux-lvm`, `nt-ldm` and `nt-storage-spaces` read the metadata of a
volume manager and tell where the bytes of its volumes are. The format of
`nt-storage-spaces` has no documentation from Microsoft. Real pools of Windows 11
prove it; older pools come from published research only. The documentation of the
crate tells what it refuses.

Mount integration lives in `fsmnt-drivers`, whose adapters implement
`fsmnt_vfs::TargetFilesystem` and `fsmnt_driver_api::FilesystemDriver`.

Most parser crates are vendored from tracium. `fs-f2fs` and `fs-qnx6` are
first-party implementations of the same portable parser boundary.

Crates here are workspace members (`crates/formats/*`) and follow the same
rules as every other member: workspace-inherited lints and dependencies,
standard Cargo layout, no file over 1000 lines. See
[AGENTS.md](../../AGENTS.md).
