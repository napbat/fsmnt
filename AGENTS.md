# Agent rules

These rules apply to each agent and each person that changes this repository. Obey all rules in
all changes.

## Standards

This repository follows [napbat/standards](https://github.com/napbat/standards). It is a library
or tool repository. Read the rule that your change engages. This file holds only the rules that
are specific to this repository.

This repository differs from the standards in these points:

- Git tracks `Cargo.lock`. CI builds the release archives with `--locked` and attests them, so a
  release needs a repeatable build.
- The fuzz crate is a workspace member (`crates/fsmnt-fuzz`). It builds on the stable toolchain,
  so the lints and Clippy cover it. Only `cargo fuzz` needs nightly.
- The lint block also denies `missing_debug_implementations`.
- There is no `clippy.toml`. The Clippy default of 100 lines for each function applies.

## Checks

```sh
mise install   # Rust, prek, nextest and Python
prek install   # the pre-push hooks
```

- `mise run lint` runs the format check, Clippy and the layer policy. The pre-push hooks of
  `prek.toml` run the same commands.
- `mise run check-changed` runs the lint, and then nextest for the packages that the changes reach
  and for their dependents. Run it before you report a change as complete.
- `mise run ci` runs every check: it adds Clippy with the default features, the `no_std` check, the
  tests of the whole workspace, the doc tests and `cargo doc`. Run it before a merge.

Do not push with `--no-verify`.

A build on one operating system does not compile the `#[cfg]` code of the others. CI runs Clippy
on Linux, Windows and macOS. If you change platform code, run Clippy for that target before you
push. On Windows, WSL covers Linux:

```sh
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

## Crates

The root `Cargo.toml` is only the workspace. From the lowest layer to the highest:

- `fsmnt-parser-core`: the `no_std` parser foundation. It holds the reader and error traits, the
  traversal interfaces, the detection of filesystems, the GPT and MBR structures, and the `BlockMap`
  of a volume over several disks.
- `crates/formats/*`: one parser for each format, and the layers that they share (`nt-compression`,
  `linux-fscrypt`). `fs-*` read a filesystem. `linux-md`, `linux-lvm`, `nt-ldm` and
  `nt-storage-spaces` read the metadata of a volume manager. The directory is not a crate.
- `fsmnt-vfs`: the `TargetFilesystem` trait and its optional write side `WritableFilesystem`, the
  entries, the handles, the `FsTree`, the host-directory backend `DirFilesystem`, and the
  `MountConfig`.
- `fsmnt-device`: the bytes of a disk. It holds the drive traits, the partition readers, the readers
  for damaged media, and `AssembledVolume` for a volume over several disks. It re-exports the
  device-facing parsing API of `fsmnt-parser-core`.
- `fsmnt-hostfile`: `HostFile`, a file or a device of the host that many threads read at the same
  time.
- `fsmnt-image`: the readers and the writer of disk images.
- `fsmnt-driver-api`: `FilesystemDriver` and `DriverRegistry`, the plug-in point for drivers.
- `fsmnt-drivers`: the drivers for the formats of this repository.
- `fsmnt-proxy`: the privileged read helper. `fsmnt-host` first tries direct access. If the system
  denies it, the crate gets a read-only handle from the elevated `fsmnt-proxy-server`.
- `fsmnt-host`: the drives and volumes of this computer, with one module for each system.
- `fsmnt-mount`: the mount backends, FUSE on Unix and Dokan on Windows.
- `fsmnt`: the library that puts these together (`Disk`, `Partition`, `Volume`).
- `fsmnt-cli`: the program `fsmnt`, a thin command line over the library. Each command has a module
  in `src/commands/`.
- `fsmnt-testkit`: the test readers, the fixture helpers and the synthetic block devices.
- `fsmnt-fuzz`: the libFuzzer targets.
- `fsmnt-kernel-check`: a small kernel that opens volumes through `fsmnt-drivers`. On a host it is an
  empty program.

## Layers

`scripts/check_layer_policy.py` checks these rules. Its header states each rule by number.

- `fsmnt-parser-core` owns the byte parsing. It depends on no mount crate and no device crate.
- A format crate depends only on `fsmnt-parser-core` and on other format crates. It exposes its own
  parser API and does not implement the mount traits.
- `fsmnt-device` owns the device I/O. It knows no filesystem interface. Do not copy a
  parser into it. Re-export the item of `fsmnt-parser-core`.
- `fsmnt-drivers` translates the errors, paths, metadata and readers of a parser. Only this crate and
  `fsmnt-fuzz` depend on a format crate.
- Each crate up to `fsmnt-drivers` and `fsmnt-image` also serves inside the driver of an operating
  system, so it is `no_std` (see [Crates without std](#crates-without-std)). `fsmnt-hostfile`,
  `fsmnt-proxy`, `fsmnt-host`, `fsmnt-mount`, `fsmnt` and `fsmnt-cli` need a host.
- Only `[dev-dependencies]` name `fsmnt-testkit`. The exceptions are the build script of
  `fsmnt-kernel-check`, which makes its images, and `fsmnt-fuzz`, whose programs need them.

A platform crate compiles to an empty library on the other systems. Put its dependencies in
`[target.'cfg(...)'.dependencies]` and its modules behind `#[cfg(...)]`. A workspace build then
succeeds on each system.

## Manifests

The root `Cargo.toml` holds the shared configuration. The layer policy checks each manifest.

- Declare each dependency one time, in `[workspace.dependencies]`. A crate takes it with
  `<name> = { workspace = true }` and adds the features that it needs.
- Inherit `version`, `edition`, `rust-version` and `[lints]` from the workspace.

## Format crates

Most format crates are vendored from tracium. `fs-f2fs` and `fs-qnx6` are first-party. All of them
follow all rules of this file. In a vendored crate, prefer a change that also fits upstream.

## Crates without std

`fsmnt-parser-core`, each format crate, `fsmnt-vfs`, `fsmnt-device`, `fsmnt-image`,
`fsmnt-driver-api` and `fsmnt-drivers` are `no_std` with `alloc` by default and must stay so.
`scripts/check_no_std.py` checks these rules. It also runs Clippy over the `no_std` feature sets,
because a run over the workspace turns on `std` in each crate. It builds each crate for two targets
that have no `std`, because a build for the host accepts a dependency that links `std`. At the end it
links `fsmnt-kernel-check`, and runs it if QEMU is installed (CI must have it): each allocation of an
open, a list, a read and a change fails one time, a second request runs while the first one waits, and
the stack has a limit. `python scripts/check_no_std.py --kernel` does only this step. Add a new format
to the cases of the kernel.

- Keep `#![cfg_attr(not(feature = "std"), no_std)]`. Above the parsers, the unit tests can use the
  host: `#![cfg_attr(not(any(feature = "std", test)), no_std)]`. `nt-compression` is always
  `#![no_std]`.
- Put only what needs a host behind `std`: a path of the host, a thread, a clock. A function that
  reads or writes a volume works without it.
- In a parser, take the I/O traits and `ErrorKind` from `fsmnt_parser_core::io`. The traits are those
  of `std::io` with `std`, and those of `nostdio` without it. The `std` feature turns on
  `fsmnt-parser-core/std`.
- Do not put `std` in the default features. Do not let another feature turn on `std`.
- Set `default-features = false` for each of these crates in `[workspace.dependencies]`. A consumer
  that needs `std` asks for it with `features = ["std"]`.
- Put a dependency that links `std` behind the `std` feature or in `[dev-dependencies]`. The one
  exception is the feature `arbitrary`, which serves fuzz targets on a host.

## Code inside a driver

The crates without `std` can run in the kernel of an operating system. There, many requests use one
volume at the same time, a stack has 12 to 24 KiB for all callers together, and an allocation can
fail. These rules apply to the product code of those crates.

- A read and a change take `&self`. A volume and an open file are `Send + Sync`.
- A source of bytes is a `ReadAt` or a `WriteAt`, which has no position. A request that calls a
  parser makes a `ReadCursor` of its own.
- A volume that only reads holds no lock while it waits for a source. Keep a buffer or a cache in a
  `fsmnt_parser_core::memory::Spare`. Each request takes one and puts it back.
- A volume that changes uses `fsmnt_parser_core::sync::Lock`, which can sleep. Hold a `spin` lock only
  for a few instructions, and never during I/O. Lock in the order of `LockRank`, and a
  `spin` lock last. In a test, `checked_locks` and `DataSource` of `fsmnt-testkit` find a wrong order
  and a lock of the metadata during I/O for data.
  - Have the lock of the metadata alone only for the changes of the metadata. Write the data of a file
    without it: reserve the space, write the data, then record the space and the size.
  - Share the lock of an open file for a read and for a write of its data. Have it alone only to cut
    the file or to change how it stores its data, so that no request uses space that is free again.
- Put no array of more than 512 bytes in a local variable. Do not recurse to a depth that the media
  decides. Put a larger value on the heap with `try_box_with`. Use `sort_unstable`, because `sort` and
  a `BTreeMap` from an iterator need 4 KiB of stack.
- Return an error if an allocation fails, for each size that comes from the media or from the
  request, and for each allocation of a read of an open file. Use `try_reserve`, or the functions of
  `fsmnt_parser_core::memory`. `vec![..]`, `Box::new` and `push` stop the system.
- Before you choose a dependency, look at its license. A module of the Linux kernel is GPL-2.0-only,
  so a crate with only Apache-2.0 needs a feature that leaves it out.

## Rust guidelines

The crates follow the
[Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/) of Microsoft.

- If a lint has no fix in the code, put `#[expect(lint, reason = "...")]` on the smallest item. The
  expectation must hold for each target and each feature set that builds the item. Gate dead code
  with `#[cfg(...)]`.
- For a number, prefer `From`, `TryFrom`, a byte conversion, or `cast_signed` and `cast_unsigned`.
  Expect a cast lint only for an invariant of the format, FFI, SIMD or a `const`. The reason states
  the exact bound.
- Give each public type a `Debug` implementation. Derive it for plain data. For a reader, a buffer
  or a trait object, print the state that identifies it and end with `finish_non_exhaustive`. Never
  print a key or the content of a disk.
- A fallible function returns a typed error that implements `std::error::Error` or
  `core::error::Error`. Keep the cause in `source()`.
- Name each item of a re-export. Do not use a glob (`pub use foo::*;`).
- Treat each image and each device as hostile. Check each offset, length and count that it states
  before you use it. A malformed image gives an error, not a panic.
- A mount is read-only unless the user asks for changes. Write to a source only from an
  implementation of `WritableFilesystem`, which a filesystem returns from `writer()`. A filesystem
  driver gets an image for writes only through `FilesystemDriver::open_writable`. The library writes
  the bytes of an image only through `ImageWriter`, and it does not write to a drive. Report a missing operation
  as `FsError::Unsupported`; do not ignore a change.

## Tests

- Keep a unit test in the crate that it exercises. Put a test of the public API or of more than one
  crate in `tests/`.
- Put a part of module `foo` in `foo/bar.rs`, not in a sibling `foo_bar.rs`. Keep a compound name only
  when it is one term, such as the on-disk structure `volume_name`.
- Name a program, test, benchmark or example in kebab case, and a module in snake case. The layer
  policy checks this rule.
- Put the unit tests of `foo.rs` in `foo/tests.rs` when they are long. Split them by topic in
  `foo/tests/`.
- Put an integration test in a module of an existing test binary of its package, for example
  `crates/formats/fs-ext/tests/ext/`.
- Put a generic test helper in `fsmnt-testkit`. Keep a helper of one crate in the `support` module
  of its test binary.
- Add a regression test for each defect. Make sure that the test fails before the fix. Git tracks
  the recorded fuzz crashes in `tests/crashes/`.
- Do not remove or weaken a test to make a change pass.

Git ignores most fixtures (`**/testdata/*.img`, `testfs*`). The `testdata/gen-fixtures.sh` of each
crate makes them. A test skips itself when its fixture is absent, with one exception: the tests of
`fs-ext` fail. Generate the images of `fs-ext` first. On Windows, run the script in WSL, because it
needs e2fsprogs. Git tracks the exFAT `testfs1` and the ext4 fscrypt image, so their tests always
run.

## Language

Write new and changed text in the style of
[technical-writing](https://github.com/napbat/standards/blob/main/standards/practices/technical-writing.md).
This includes doc comments, code comments, Markdown files and commit messages.

Write a commit message as `area: summary`, with a lowercase summary. Use the crate or module name as
the area (for example `fs-ext`, `cli`, `ci`).

## Releases

A push of a `v<version>` tag makes a release. The tag must equal `v` and the `version` of
`[workspace.package]`. "Releasing" in [README.md](README.md#releasing) gives the steps.

- `.github/workflows/ci.yml` builds one archive for each target. When that run passes,
  `.github/workflows/release.yml` attaches the archives to a GitHub release.
- `release.yml` starts from `workflow_run`, so only the copy on `main` has an effect.
- Do not rename an archive. mise matches the target triple in its name.
