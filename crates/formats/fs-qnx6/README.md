# fs-qnx6

`fs-qnx6` reads and changes normal QNX6 Power-Safe filesystems, in safe
Rust. The reader supports little- and big-endian volumes, validates both
checksummed superblocks, selects the newest valid snapshot, walks all five
levels of the uniform pointer tree, resolves inline and long filenames,
recovers exact directory tombstones from the preceding valid snapshot, and
performs ranged sparse-file reads. Recovered names remain addressable and are
reported as deleted to mount/forensic consumers.

The default build is `no_std` with allocation support. Enable `std` for
ordinary `std::io::Read + std::io::Seek` sources. Mount integration lives in
`fsmnt-drivers`; this crate only parses the portable on-disk format.

## Writer

`Qnx6Writer` creates, writes, links, moves and removes files and directories in
both byte orders, for many threads at the same time.

**No QNX system has checked its volumes.** The judges were the reader of this
crate, a checker in the tests that compares all trees with the bitmap, and the
Linux driver (`testdata/check-with-linux.sh`). So keep a copy of a volume that a
QNX system needs. `fsmnt mount --read-write` uses the writer, and stores the changes
every few seconds.

- A change never writes to a block of the last snapshot. A stop at any point
  leaves that snapshot.
- The writer makes a snapshot in `flush` and `finish`, before a change if 1024
  blocks of metadata are in memory, and if the volume is full. QNX also makes one
  every ten seconds. The program must call `flush` for that.
- It fills holes with zeros, because QNX before 7.1 does not know files with
  holes.
- It refuses a volume with an unknown version, flag or layout of the system area,
  and a volume with a damaged superblock. `Qnx6Writer::repair_superblock` copies
  the valid superblock over the damaged one.
- The bitmap stays in memory three times, and four times during a snapshot. That
  is 128 KiB for each GiB with blocks of 4 KiB at most.

Linux 6.12 mounts such a volume, but it always takes the trees from the first
superblock. If the second one is newer, Linux shows the snapshot before.

## Limits

The QNX MMI variant uses a different superblock layout and is not treated as
a normal Power-Safe volume.

Format references:

- [QNX6 filesystem documentation](https://docs.kernel.org/filesystems/qnx6.html)
- [Linux on-disk structure definitions](https://github.com/torvalds/linux/blob/master/include/linux/qnx6_fs.h)
- [Measurements of volumes from QNX 6.5](https://github.com/stass/fsimg/blob/master/docs/qnx6-research.md):
  the system area, the status of an inode, the link count and the flags
- [QNX Power-Safe filesystem overview](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.user_guide/topic/fsystems_QNX6_filesystem.html)

```sh
cargo check -p fs-qnx6 --no-default-features
cargo test -p fs-qnx6 --all-features
```
