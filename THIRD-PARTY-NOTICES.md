# Third-party notices

`fsmnt` is licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
Some components under `crates/formats/` derive from third-party projects. Those
portions remain under the copyright of their original authors, reproduced here
as their licenses require.

## fs-ntfs

`crates/formats/fs-ntfs` derives from the **`ntfs`** crate by Colin Finck.

- Upstream: <https://github.com/ColinFinck/ntfs>
- Upstream license: `MIT OR Apache-2.0` — the same dual license this workspace
  uses, so the terms carry over unchanged.

```
Copyright 2021 Colin Finck <colin@reactos.org>
```

The vendored copy has been modified for this workspace: it parses through the
first-party `fsmnt-parser-core` reader and error traits rather than upstream's
own I/O abstraction, and follows this repository's lint, documentation, and
file-length rules.

## nt-compression

`crates/formats/nt-compression/tests/lzxpress-compat.rs` uses cross-compatibility
test vectors from **`rust-lzxpress`**.

- Upstream: <https://github.com/MagnetForensics/rust-lzxpress>
- Upstream license: MIT

```
Copyright (c) 2021 Comae Technologies
```

Only the test vectors are reused; the LZNT1, XPRESS, XPRESS Huffman, LZX,
LZX CAB, and LZXD decoders in this crate are independent implementations.

## nt-storage-spaces

`crates/formats/nt-storage-spaces/src/record.rs` has the order and the types of the
fields of each record version from **`DiscUtils`** (`DiscUtils.StorageSpaces`).

- Upstream: <https://github.com/LTRData/DiscUtils>
- Upstream license: MIT

```
Copyright (c) 2008-2011, Kenneth Bell
Copyright (c) 2014, Quamotion

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the "Software"),
to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

The parser itself is an independent implementation in Rust.

## Format documentation

The reference documentation under `crates/formats/*/docs/` describes on-disk
formats specified or documented by third parties. It is derived from published
specifications and public source, cited inline in each document — notably the
Linux kernel (`fs/btrfs`, `fs/ext4`) for Btrfs and ext, Apple's *Apple File
System Reference* for APFS, and Microsoft's open specifications (MS-FSCC,
MS-EFSR, MS-PATCH) for NTFS. These describe formats; they are not code from
those projects.

## Dependencies

`fs-btrfs` and `fs-f2fs` read Zstandard data with **`structured-zstd`**, which has
the license Apache-2.0 only. That license is not compatible with GPL-2.0-only. A
program with such a license must turn off the `zstd` feature of
`fs-btrfs`, `fs-f2fs`, `fsmnt-drivers` or `fsmnt`.

Crates consumed from crates.io keep their own licenses, which are not
reproduced here. Generate a complete dependency-license report with
[`cargo-about`](https://github.com/EmbarkStudios/cargo-about) or audit them
with [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny):

```sh
cargo deny check licenses
```
