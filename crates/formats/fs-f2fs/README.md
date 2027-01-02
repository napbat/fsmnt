# fs-f2fs

`fs-f2fs` is a safe, read-only parser for F2FS, the filesystem of most Android
phones. Its default build is `no_std` with `alloc`.

```rust,ignore
let volume = F2fs::new(source)?;
let inode = volume.resolve_path([&b"media"[..], b"photo.jpg"])?;
let file = volume.open_file(inode)?;
let count = file.read_at(&volume, 0, &mut buffer)?;
```

## What it reads

- Both superblocks and both checkpoint packs. A damaged copy is replaced by the
  other one.
- Files with inline data, direct, indirect and double indirect nodes, holes and
  device aliases. Symbolic links, device files and hard links.
- Inline and hashed directories, also casefolded ones. The feature
  `unicode-casefold` adds the letters that are not ASCII.
- Extended attributes in the inode and in a node, with access control lists in the
  form of Linux.
- Compressed clusters with LZO, LZO-RLE and LZ4. The feature `zstd` adds zstd. Its
  decoder has the license Apache-2.0 only, which is not compatible with
  GPL-2.0-only.
- Encrypted files, names and links through `linux-fscrypt`, with policies of
  version 1 and 2, also with `AES-256-HCTR2` names. Without its key, a name has the form that Linux shows.
- Blocks from 4 KiB to 64 KiB, volumes over several devices, and zoned devices.
  Only the first device has a superblock. `F2fs::find_device` finds the place of
  another one from its node blocks.

## After an unclean stop

`F2fs::new` applies the files that `fsync` wrote after the last checkpoint, in
memory. `F2fsView::Checkpoint` leaves them out. `F2fs::recovery` tells what was
newer.

A volume whose checkpoint is disabled, as during an update of Android, shows its
last checkpoint. Linux also drops the later changes.

## What it does not do

- It does not check the content of a file with fs-verity.
- It does not read quota files. Free space comes from the checkpoint.
- A lookup in an encrypted directory that is not casefolded compares all names.

## Tests

`testdata/gen-fixtures.sh` makes the images. It starts a kernel with F2FS in QEMU,
which fills the volumes and lists their files. Git tracks the small images. With
`--large`, the script also makes the ones that Git ignores.

## References

- [F2FS documentation](https://docs.kernel.org/filesystems/f2fs.html)
- [Structures on the disk](https://github.com/torvalds/linux/blob/master/include/linux/f2fs_fs.h)
