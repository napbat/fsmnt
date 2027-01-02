# fs-apfs test fixtures

APFS fixture images for the `fs-apfs` integration tests
(`crates/formats/fs-apfs/tests/real-image.rs`).

Git tracks the images with the extension `.zst`. It ignores `*.img`, which the
scripts below make, and a test without its image does nothing.

## Generating the fixtures

### Linux

```sh
crates/formats/fs-apfs/testdata/gen-fixtures.sh
```

It needs Docker and `/dev/kvm`. The script gets `mkapfs` and builds the kernel module
of [`linux-apfs/linux-apfs-rw`], starts a kernel in QEMU and fills the images there.

### The containers for changes

```sh
crates/formats/fs-apfs/testdata/check-with-linux.sh --make-images
```

This makes `empty-*.img.zst` and `filled-*.img.zst`, which Git tracks. Without the option,
the script lets the programs of Linux check what the writer makes from them: `apfsck`, and
the kernel module, which compares all files, changes some, and runs `apfsck` again.

### macOS

```sh
hdiutil create -size 32m -fs APFS -volname Test -layout NONE apfs
diskutil image attach apfs.dmg            # mount, copy files in, detach
```

then rename the resulting raw image to `apfs.img`.

`apfs-multi-volume.img` can **only** be produced on macOS: `mkapfs`
writes a single volume per container, so a second volume must be added
with `diskutil apfs addVolume <container> APFS Data`. Its integration
test skips when the fixture is absent, so the Linux route still leaves a
green build.

[`linux-apfs/linux-apfs-rw`]: https://github.com/linux-apfs/linux-apfs-rw

## Fixtures and the APFS features they exercise

| Image | Features |
|-------|----------|
| `apfs.img` | Plain case-sensitive single-volume container; a directory, a regular file, a large multi-extent file, a symlink, and a user xattr. |
| `apfs-case-insensitive.img` | Case-insensitive + normalization-insensitive volume — hashed directory keys. |
| `linux-case-sensitive.img.zst`, `linux-case-insensitive.img.zst` | Each type of file, owners and rights, hard links, attributes in the record and in a stream (a resource fork), and a directory with 801 names. The `.tsv.zst` beside each has what Linux shows. macOS did not make these images: they have no compressed file and no device number of macOS. |
| `empty-*.img.zst` | Containers of `mkapfs` without files, from 1 MiB to 300 MiB. |
| `filled-*.img.zst` | Files of the kernel module for the tests of the writer: a clone, holes, hard links, 300 names, and in one of them a snapshot. |
| `apfs-multi-volume.img` | A container with two volumes, exercising volume enumeration and selection. macOS-only — see above. |

When adding a fixture, give its files distinctive per-block byte patterns
so a mis-mapped extent is caught by content comparison rather than hidden
by coincidental zeros.

## Crash-repro fixtures

A reproducer for any APFS fuzzer finding (see `fuzz/fuzz_targets/apfs/`)
should be committed here as `crash-<target>-<id>.bin` and covered by a
regression test, so a fixed crash never silently returns.
