# fs-btrfs

`fs-btrfs` reads and writes Btrfs volumes in safe Rust. Its default build is `no_std`
with `alloc`, and it reads zlib and LZO extents. The `zstd` feature adds
Zstandard extents. Its decoder has the license Apache-2.0 only, which is not
compatible with GPL-2.0-only. All decoders are in Rust, and the crate forbids
unsafe Rust. `Btrfs` is the reader, and `BtrfsWriter` changes a volume.

## Validation model

Fixed-width records use typed little-endian layouts with compile-time size
checks. Variable-length records use checked arithmetic and bounded slices.
The parser verifies:

- superblock-mirror identity, checksum, geometry, features, and SYSTEM chunks,
  selecting the newest valid generation across the 64 KiB, 64 MiB, and
  256 GiB mirror locations;
- typed historical root backups, with automatic read-only rollback when the
  live root or chunk tree is corrupt;
- chunk types, profiles, stripe geometry, and non-overlapping logical ranges;
- tree-block checksums, identity, generation, owner, level, key ordering,
  pointers, and packed leaf-item boundaries;
- inode, root, directory, extent, and checksum-item invariants; and
- extent-tree-v2 global-root sets and block-group assignments; and
- data checksums, including per-block-group global checksum roots and retrying
  healthy replicas after checksum failures.

These checks follow the Linux Btrfs tree checker and the documented on-disk
format:

- <https://github.com/torvalds/linux/blob/master/fs/btrfs/tree-checker.c>
- <https://github.com/torvalds/linux/blob/master/fs/btrfs/disk-io.c>
- <https://github.com/torvalds/linux/blob/master/fs/btrfs/volumes.c>
- <https://btrfs.readthedocs.io/en/latest/dev/On-disk-format.html>

## Deliberate scope

- A pending fsync tree log is projected over committed filesystem trees,
  including creates, overwrites, holes, truncation, extension, deletion,
  rename, directory authoritative ranges, and logged data checksums.
- Multi-device reads support single, DUP, RAID0, RAID1, RAID1C3, RAID1C4,
  RAID10, RAID5, and RAID6 chunks. Missing members are accepted when the
  chunk profile remains readable; RAID5/6 data is reconstructed from P/Q
  parity, including checksum-driven recovery from silent corruption.
- Read-only seed devices, writable sprouts, and chained seed layers are
  resolved by device UUID even when filesystem-local device IDs overlap.
- Extent-tree-v2 loads every extent, checksum, and free-space global root and
  selects checksums through typed block-group-tree items.
- If live-tree initialization fails, valid embedded backup roots are tried from
  newest to oldest. Recovery can pair a historical filesystem root with either
  the current chunk tree or its matching historical chunk tree.
- RAID-stripe-tree and remap-tree layouts remain rejected through their
  incompatibility feature bits.

`read_file_range` performs bounded sparse, uncompressed, and compressed reads.
The compatibility `read_file` helper still returns a complete `Vec`; mount
backends use the bounded interface instead.

## Writer

`BtrfsWriter` creates, writes, links, moves and removes files and directories of
one subvolume, and it makes subvolumes and snapshots. Many threads can use it at
the same time.

- Changes are in memory until `flush` or `finish`, or until a transaction is
  large. A crash leaves the volume as it was at the end of a commit.
- It has no log for single files. So `flush` for one file also writes the
  changes of the other files.
- It writes single, DUP, RAID0, RAID1, RAID1C3, RAID1C4 and RAID10 chunks, with
  all checksums that Btrfs has, and it makes new chunks.
- New data has no compression. Files with `nodatacow` or `nodatasum` stay as
  they are, and their data changes in place.
- It marks the numbers of quotas as old, and Linux counts them again.
- It refuses a volume with a log tree, RAID5 or RAID6 chunks, a missing device, a
  seed device, zones, the extent tree v2, the RAID stripe tree, simple quotas or
  an unknown feature.

`testdata/check-with-linux.sh` lets Linux and the writer change the same volumes
one after the other, and checks each step with `btrfs check` and a scrub. It needs
Docker and `/dev/kvm`.

## Verification

Run the crate in both capability modes and exercise its real generated
fixtures:

```powershell
cargo check -p fs-btrfs --no-default-features
cargo test -p fs-btrfs --all-features
```

The structure-aware libFuzzer target covers raw and canonical mutations of
superblocks, SYSTEM chunks, ordinary chunks, tree blocks, metadata items,
file extents, and all supported compression decoders:

```powershell
.\scripts\run_btrfs_fuzz.ps1 -Runs 100000 -MaxLength 131072
cargo bench -p fs-btrfs --features fuzzing --bench parser
```
