# fsmnt fuzzing

This first-party crate keeps fuzz sources in Cargo's standard `src/bin`
layout.

## Damaged images

These targets share one harness, `src/lib.rs`:

| Target | What it does |
|---|---|
| `f2fs`, `deleted-ext`, `deleted-fat`, `deleted-exfat`, `deleted-ntfs` | opens a damaged volume, reads all that its driver tells, and looks for deleted files |
| `linux-volumes`, `dynamic-disks`, `storage-spaces` | puts volumes together from damaged disks, also without one of them |
| `vhd`, `vhdx` | reads and changes a damaged file |
| `write-fat`, `write-exfat`, `write-ext`, `write-ntfs`, `write-qnx6` | changes a damaged volume; files that the changes do not touch must stay as they are |

An input does not hold an image. It tells which fixture to take, which sectors to damage and
what to do then. The harness runs each fixture one time without damage, and damages only the
sectors that this run read. To add a format, add a function to `src/fixtures.rs` and a program
with the operation to `src/bin`.

`cargo fuzz` builds with `--cfg fuzzing`. `fsmnt_parser_core::is_checksum` then accepts each
checksum, because random damage would otherwise never get behind the check.

Run them on Linux. On Windows, libFuzzer does not save the input of a panic:

```sh
cargo +nightly fuzz run f2fs --sanitizer none --fuzz-dir crates/fsmnt-fuzz -- \
  -max_total_time=600 -max_len=600 -len_control=0 -timeout=20 -malloc_limit_mb=64
```

`-malloc_limit_mb` finds an allocation whose size the image decides. The crates have no unsafe
code that needs `AddressSanitizer`, and without it a target is about ten times faster. If a new
nightly has lints that the code does not pass, set `RUSTFLAGS="--cap-lints warn"`.

## Btrfs

The control record of `btrfs-parser` is a typed little-endian structure; discriminants
are converted to semantic enums before calling `fs-btrfs`. Canonical mutation
modes are serialized by `fs-btrfs` itself, so the harness does not duplicate
Btrfs field offsets.

List and run the targets from the workspace root:

```powershell
cargo +nightly fuzz list --fuzz-dir crates/fsmnt-fuzz
cargo +nightly fuzz run btrfs-parser --fuzz-dir crates/fsmnt-fuzz -- -max_len=131072
```

Use `-runs=N` for a bounded regression campaign. Corpus and artifact
directories are generated locally and ignored by Git.

On Windows, cargo-fuzz links the MSVC AddressSanitizer runtime dynamically.
The workspace helper locates the matching Visual Studio runtime, scopes its
directory to the child process, and runs a bounded campaign:

```powershell
.\scripts\run_btrfs_fuzz.ps1 -Runs 100000 -MaxLength 131072
```
