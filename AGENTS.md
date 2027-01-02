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

The root package `fsmnt` is the library that re-exports the member crates and holds the platform
dispatch (`src/lib.rs`). Its program (`src/main.rs`) is a thin command line over the library.

- `fsmnt-core`: the `TargetFilesystem` trait and its optional write side `WritableFilesystem`, the
  entry and metadata types, the host-directory backend `DirFilesystem`, the `MountConfig` of the
  backends, and the listing filters. It is platform-neutral.
- `fsmnt-parser-core`: the `no_std` parser foundation. It holds the reader and error traits, the
  traversal interfaces, the BPB and filesystem detection, and the GPT and MBR structures.
- `fsmnt-device`: the block devices. It holds `HostDriveEnumerator`, `Disk`, `PartitionReader`, the
  image readers, the source graph, the device sets, and `FilesystemDriver` with `DriverRegistry`.
  It re-exports the device-facing parsing API of `fsmnt-parser-core`. It ships no filesystem
  driver: a consumer registers each driver.
- `fsmnt-device-windows`, `fsmnt-device-linux`, `fsmnt-device-macos`: the drive enumeration, the raw
  open, and the resolution from a partition extent to the logical block views of the system.
- `fsmnt-proxy`: the privileged read helper. A drive crate first tries direct access. If the system
  denies it, the crate gets a read-only handle from the elevated `fsmnt-proxy-server`.
- `fsmnt-fuse`, `fsmnt-dokan`: the mount backends for Unix (FUSE) and Windows (Dokan).
- `fsmnt-drivers`: the adapters from the format parsers to `TargetFilesystem` and
  `FilesystemDriver`.
- `fsmnt-testkit`: the test readers, the fixture helpers and the synthetic block devices.
- `fsmnt-fuzz`: the libFuzzer targets.
- `crates/formats/*`: the filesystem parsers and the layers that they share. The directory is not a
  crate. `nt-compression` and `linux-fscrypt` are shared layers, not parsers.

## Layers

`scripts/check_layer_policy.py` checks these rules. Its header states each rule by number.

- `fsmnt-parser-core` owns the byte parsing. It depends on no mount crate and no device crate.
- A format crate depends only on `fsmnt-parser-core` and on other format crates. It exposes its own
  parser API and does not implement the mount traits.
- `fsmnt-device` owns the device I/O. Do not copy a parser into it. Re-export the item of
  `fsmnt-parser-core`.
- `fsmnt-drivers` is the `std` boundary. It translates the errors, paths, metadata and readers of a
  parser. Only this crate and `fsmnt-fuzz` depend on a format crate.
- Only `[dev-dependencies]` name `fsmnt-testkit`.

A platform crate compiles to an empty library on the other systems. Put its dependencies in
`[target.'cfg(...)'.dependencies]` and its modules behind `#[cfg(...)]`. A workspace build then
succeeds on each system.

## Manifests

The root `Cargo.toml` holds the shared configuration. The layer policy checks each manifest.

- Declare each dependency one time, in `[workspace.dependencies]`. A crate takes it with
  `<name> = { workspace = true }` and adds the features that it needs.
- Inherit `version`, `edition`, `rust-version` and `[lints]` from the workspace.

## Format crates

Most format crates are vendored from tracium. `fs-qnx6` is first-party. All of them follow all
rules of this file. In a vendored crate, prefer a change that also fits upstream.

A format crate is `no_std` by default and must stay so. `scripts/check_formats_no_std.py` checks
these rules. It also runs Clippy over the `no_std` feature sets, because a run over the workspace
turns on `std` in each parser. It builds each crate for two targets that have no `std`, because a
build for the host accepts a dependency that links `std`.

- Keep `#![cfg_attr(not(feature = "std"), no_std)]`. `nt-compression` is always `#![no_std]`.
- Take the I/O traits and `ErrorKind` from `fsmnt_parser_core::io`. The traits are those of `std::io`
  with `std`, and those of `nostdio` without it. The `std` feature turns on `fsmnt-parser-core/std`.
- Do not put `std` in the default features. Do not let another feature turn on `std`.
- Set `default-features = false` for each format crate in `[workspace.dependencies]`. A consumer
  that needs `std` asks for it with `features = ["std"]`.
- Put a dependency that links `std` behind the `std` feature or in `[dev-dependencies]`. The one
  exception is the feature `arbitrary`, which serves fuzz targets on a host.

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
