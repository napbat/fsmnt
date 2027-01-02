# fsmnt

[![CI](https://github.com/napbat/fsmnt/actions/workflows/ci.yml/badge.svg)](https://github.com/napbat/fsmnt/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Cross-platform **read-only** virtual mounting for raw, Expert Witness Format
(EWF), VHD, and VHDX filesystem images and block devices. `fsmnt` parses
on-disk filesystems in Rust — the parsers and their decompressors are pure
Rust — and presents them as a browsable volume, so files can be inspected and
copied with ordinary OS tools — no kernel driver for the guest filesystem
required, and nothing is ever written back to an image or a device.

| Platform      | Mount backend | Mount target              |
|---------------|---------------|---------------------------|
| Linux / macOS | FUSE          | directory mountpoint      |
| Windows       | Dokan         | drive letter or directory |

## Supported filesystems

| Filesystem   | Notes                                                            |
|--------------|------------------------------------------------------------------|
| NTFS         | NTFS 3.x, as used from Windows 2000 through Windows 11           |
| FAT12/16/32  |                                                                  |
| exFAT        |                                                                  |
| ext2/3/4     | fscrypt decryption with `--fscrypt-key` (Android FBE) and fs-verity; journal and orphan replay applied as overlays, and to the image only with `--read-write --repair` |
| APFS         | containers with multiple volumes, selectable by name, role, or index; no macOS has checked what `--read-write --unproven-writes` makes |
| Btrfs        | subvolumes, single/DUP/RAID0/1/1C3/1C4/10/5/6 profiles, zlib/LZO/Zstd compression, seed devices |
| F2FS         | the filesystem of most Android phones: fscrypt decryption with `--fscrypt-key`, LZO/LZ4/Zstd compression, several devices; files that `fsync` wrote before an unclean stop are recovered in memory |
| QNX6         | Power-Safe filesystems in either byte order; newest valid superblock snapshot selected automatically; no QNX system has checked what `--read-write` makes |
| BitLocker    | NTFS, FAT or exFAT inside, also on a BitLocker To Go drive; all ciphers of Windows 7 and later; unlocks with a recovery password, a `.BEK` file, or the clear key of a suspended volume |

Partition tables (GPT and MBR, including extended/logical MBR partitions) and
bare unpartitioned filesystems are both handled, and filesystem type is
auto-detected from the format's identifying structures.

## Read-only guarantees

The `fsmnt` program never writes to a drive, and it writes to an image only if the
mount has `--read-write`. Without that option it opens each source read-only, and
the volume is presented write-protected (Dokan `WRITE_PROTECT`, FUSE `ro`).
`--read-write` takes a host directory, or a raw image or a fixed VHD with FAT12,
FAT16, FAT32, exFAT, ext2, ext3, ext4, NTFS, QNX6 or APFS. If the volume needs a repair before the
first change, the mount fails, unless `--repair` permits it. For ext, the repair replays
the journal and removes the files that were open without a name. For QNX6, the repair
replaces a damaged superblock with a copy of the other one, and the last changes before
the damage can be lost.

With `--read-write`, an APFS volume also needs `--unproven-writes`, because no macOS has
checked the result. The tools of Linux have: `apfsck` and the kernel module `linux-apfs-rw`.
Keep a copy of the image. An encrypted or sealed volume, a Fusion drive, a container above
about 3 TB and one with unfinished work of macOS are refused. A container that the last
program did not close needs `--repair`, which goes on from its last checkpoint. Files that
macOS compressed do not change.

With `--read-write`, an ext volume is refused if the superblock has recorded errors, or if
it has `bigalloc`, `quota`, `project`, `mmp` or an external journal. Encrypted files,
fs-verity files and immutable files do not change, and neither do the names in encrypted
or casefolded directories. A change is safe from a stop of the system after a flush, which
the mount does every 5 seconds. On a volume without a journal, run `e2fsck` after such a
stop.

With `--read-write`, an NTFS volume is refused if a change could damage it, and the message
says what to do:

- The volume is dirty: run `chkdsk /f` on it first.
- Windows sleeps on it (hibernation, or a shutdown with fast startup): start that Windows, and
  shut it down fully with `shutdown /s /t 0`.
- Its log has changes that are not on the volume: attach it to Windows, which writes them.
- The version is not 3.0 or 3.1, or its `$MFT` needs more than one
  file record.

Files that NTFS compresses or encrypts do not change, but they can move and go. New files get
the security descriptor that Windows would give them. The owner and the rights of Unix are
stored as WSL stores them. The mount marks the volume as dirty and empties its log before the
first change, and marks it as clean at the end. So run `chkdsk /f` after a stop of the system
in between. Checkers of Linux accept the result; nobody has run `chkdsk` on it yet.

Two points that matter for evidence handling:

- **A mount that reads never replays a journal onto the source.** If an ext volume has a
  dirty journal (`INCOMPAT_RECOVER`) or pending orphans
  (`RO_COMPAT_ORPHAN_PRESENT`), the recovery is computed into an
  in-memory overlay and reads are served through it; the image bytes —
  including the free space that deleted-record carving depends on — are
  untouched. This is the "recovered" view; pass `--no-journal-replay` to
  see the on-disk state exactly as it sits (the equivalent of SQLite's
  `immutable=1`), for instance to compare against a carving tool. F2FS works the
  same way: the files that `fsync` wrote after the last checkpoint are applied in
  memory, and the option shows the checkpoint instead. NTFS, FAT, exFAT, APFS,
  Btrfs and QNX6 have no replay step. BitLocker decrypts
  in memory only.
- **A mount only succeeds when the volume is usable.** Detection refuses
  ext *backup* superblocks (they carry their block-group number, primaries
  carry 0), and the ext driver reads the root directory before it reports
  success — so an offset that merely lands on a superblock copy partway
  into a partition fails with a message naming the backup's group, and the
  byte offset the filesystem actually starts at, instead of mounting an
  empty volume that could be misread as "no data". Where a copy is what you
  want — because the primary is damaged — `--backup-superblock GROUP` asks
  for it explicitly, and `--salvage` opens a volume whose directory tree is
  unusable; see [Damaged ext metadata](#damaged-ext-metadata-backup-superblocks-and-salvage).
  FAT32, exFAT and NTFS volumes whose sector 0 is dead are opened through
  their backup boot sectors automatically; QNX6 likewise opens through its
  trailing checksummed snapshot, and F2FS through its second superblock, when
  the primary superblock is damaged. All of these read through the same
  read-only path: the backup bytes are used
  in memory, never written back — and every such fallback is announced as a
  `warn:` line (see [Damaged and partial images](#damaged-and-partial-images)).

## Prerequisites

- **Linux** — a FUSE implementation (`fuse3` and its user-space tools).
- **macOS** — [macFUSE](https://macfuse.io/).
- **Windows** — [Dokan](https://dokan-dev.github.io/).

Reading raw block devices needs privileges. `fsmnt` first tries direct access
and, when that is denied, obtains a read-only handle from the elevated
`fsmnt-proxy-server` helper — start it with `sudo fsmnt-proxy-server` (Unix)
or as Administrator (Windows) and normal user-level commands keep working.
The helper opens only storage devices, and only for reading. While it runs,
each local user can read each device, which includes the files of other users,
so do not run it on a host with users that you do not trust. `fsmnt` and the
helper must come from the same release.

## Install

### With mise

Every tagged release publishes prebuilt archives to
[GitHub Releases](https://github.com/napbat/fsmnt/releases), so
[mise](https://mise.jdx.dev/) can install `fsmnt` like any other tool through
its `github` backend — no Rust toolchain needed:

```sh
mise use -g github:napbat/fsmnt          # latest release, on PATH everywhere
mise use github:napbat/fsmnt@0.1.0       # pin a version in this project's mise.toml
```

Or declare it in a `mise.toml` and use it from tasks; mise installs it on
first use. The `[tools]` key is the backend spec, `"github:napbat/fsmnt"`,
and the value is the version — or give it a short name with an `[alias]`:

```toml
[alias]
fsmnt = "github:napbat/fsmnt"

[tools]
fsmnt = "latest"          # or "0.1.0"; same as "github:napbat/fsmnt" = "latest"

[tasks.mount-evidence]
description = "Mount the evidence image read-only"
run = "fsmnt mount evidence.E01 /mnt/evidence --partition 2"
```

The archive contains both `fsmnt` and `fsmnt-proxy-server`, and both land on
PATH. Archives are built for Linux (x86_64, aarch64; glibc ≥ 2.35), macOS
(Intel and Apple Silicon), and Windows (x86_64, aarch64), and each carries a signed
build-provenance attestation that mise verifies by default. The
[prerequisites](#prerequisites) above still apply at run time — the mount
backend (FUSE / macFUSE / Dokan) is not bundled.

mise hides releases younger than its
[`minimum_release_age`](https://mise.jdx.dev/configuration/settings.html#minimum_release_age)
(default 24 h) from `latest`, so a just-published version resolves only the
next day. To pick it up immediately, pin the version (`@0.1.0`) or exempt
this tool from the cooldown — per project:

```toml
[tools]
"github:napbat/fsmnt" = { version = "latest", minimum_release_age = "0" }
```

or once, globally: `mise settings add minimum_release_age_excludes github:napbat/fsmnt`.

### From source

```sh
cargo build --release        # binaries at target/release/fsmnt and fsmnt-proxy-server
```

To install straight from git instead (the crate is not on crates.io):

```sh
cargo install --git https://github.com/napbat/fsmnt --locked fsmnt-cli fsmnt-proxy
```

`fsmnt` is the CLI, `fsmnt-proxy` provides `fsmnt-proxy-server`. Building on
macOS needs macFUSE installed (fuser links against it); Linux needs no extra
libraries (the pure-Rust FUSE mount talks to `fusermount3` at run time), and
Windows compiles the bundled Dokan sources with MSVC.

## CLI

```sh
fsmnt drives                     # list the physical drives on this machine
fsmnt partitions SOURCE          # list the partitions of a drive or a disk image
fsmnt scan SOURCE                # find filesystems no partition table mentions
fsmnt list SOURCE                # list each file and directory, without a mount
fsmnt mount SOURCE MOUNTPOINT    # mount a directory, a disk image, or a drive
fsmnt unmount MOUNTPOINT         # release it again (`umount` works too)
```

One `mount` for all three kinds of source, and one spelling of `SOURCE` for
every command. (`mount-image` and `mount-device` were earlier, separate
commands with drifting option sets; they are gone, and everything they could
do is an option of `fsmnt mount`.)

### SOURCE — one grammar everywhere

- **a directory** — exposed as a volume of its own (`mount` only);
- **a disk image** — raw, EWF (`.E01`/`.Ex01`, first segment), VHD, or VHDX;
- **a drive** — the ID `fsmnt drives` prints (`0` on Windows, `sda` on Linux,
  `disk2` on macOS) or its operating-system device path
  (`\\.\PhysicalDrive0`, `\\?\PhysicalDrive0`, `/dev/sda`, `/dev/nvme0n1`,
  `/dev/disk2`, `/dev/rdisk2`), normalised to that ID.

Resolved in this order: an existing directory is a directory; an existing
file is an image; a device path is a drive; anything left that contains a
path separator or has a file extension is an image — so a mistyped path
fails as "cannot open image" rather than as "no such drive" — and a bare
token is a drive ID.

Say it outright when the guess would be wrong. `--image` never touches the
filesystem, so a path that is not there yet still fails *as an image*;
`--drive` accepts a device path and normalises it; `--dir` (on `mount` only)
takes a directory and says so if it is not one. The three are mutually
exclusive. `partitions`, `scan` and `list` refuse a directory outright.

### Inspect a machine's disks

```sh
fsmnt drives                 # physical drives with size, bus, and access state
fsmnt partitions 0           # the partitions of drive 0
fsmnt partitions disk.bin    # the same table for a disk image
fsmnt scan disk.bin          # filesystems the partition table does not mention
```

`partitions` prints one table shape for both kinds of source, so a drive and
an image acquired from it can be compared line for line: `#`, `NAME` (GPT
only), `TYPE`, `SIZE`, `OFFSET`, `FILESYSTEM` — plus, for a drive, a
trailing `VOLUME` column naming the operating-system volume(s) laid over
each partition and where they are mounted. That column is where the
`--volume ID` value comes from; it reads `-` when there is none, or when
volume discovery is not permitted here.

```
0: drive (Samsung SSD 990 PRO 2TB), 2.0 TB, sector size 512
GPT partition table
   #  NAME                  TYPE                  SIZE         OFFSET  FILESYSTEM  VOLUME
   0  EFI system partition  EFI System          104 MB        1048576  Fat32       \\?\Volume{5f2…}\
   1  Basic data partition  Microsoft basic da  1.9 TB      316669952  Ntfs        \\?\Volume{a71…}\ (C:)
```

The header line names the source and its size, the sector size the table was
read in (and whether that was auto-detected), the kind of table, and where
its entries came from — the media's own table, its GPT backup header, or a
scan. The footer says how to mount one of the entries.

### Volumes over several disks

LVM, Linux software RAID, Windows dynamic disks and Storage Spaces put a volume
together from several disks. fsmnt reads their metadata itself, so it also works for the disks
of another computer and on another system:

```sh
fsmnt volumes disk1.img disk2.img disk3.img
fsmnt list disk1.img --with disk2.img --with disk3.img --managed vg/root
fsmnt mount disk1.img Z: --with disk2.img --with disk3.img --managed vg/root
```

Without a disk, `volumes` looks at all drives that it can read. A RAID works with
as many missing disks as its level allows, and the command says so. A volume can
also be on another one, such as LVM on a RAID.

A volume can have a partition table, as a disk does. A virtual disk of Storage Spaces
usually has one. `volumes` lists its partitions after it. The name of a partition is the
name of the volume and the number of the partition:

```sh
fsmnt list disk1.vhdx --with disk2.vhdx --managed Pool/Data/0
```

Storage Spaces can have newer data in a write-back cache. fsmnt reads it from there, and
says so. It also says when the copies of a mirror can be different after a crash. It
does not read dual parity, and not a parity of Windows 10 or Windows Server 2022 and
older ones.

### Copy files out, without a mount

```sh
fsmnt extract disk.img --partition 2 --to ./copy                  # everything
fsmnt extract 0 Users/me/notes.txt Windows/Logs --partition 2 --to ./copy
```

This needs neither Dokan nor FUSE. The target directory must be empty or new. An
image does not have to be trusted: its names cannot lead out of the target
directory, and the copy has no symbolic links. The command lists the links, each
name that this system could not have, and each entry that it could not read
completely.
`fsmnt::extract` does the same in a program.

A copy on another system loses the owner, the rights and the attributes of a file.
`--metadata` keeps them in a file of their own:

```sh
fsmnt extract disk.img --partition 2 --to ./copy --metadata copy.jsonl
```

The file has one line of JSON for each entry, also for the links, devices and pipes
that the copy does not have:

- `path` is the path in the filesystem, and `copy` the one of the copy or `null`.
- `type`, `mode`, `uid`, `gid`, `links`, `device` (major and minor number), `file_id`,
  and the times `created`, `modified`, `accessed` and `changed`. `null` means that the
  filesystem has no such value. If fsmnt does not read a value that can exist, its key
  is also in `unknown`.
- `link_target`, `attributes` (extended attributes, with the access lists of POSIX),
  `streams` (named streams of NTFS) and `security` (the security descriptor of
  Windows). Each value has its `size_bytes`, and one of `text`, `hex` and `file`.
- `errors` tells what could not be read.

A value with more than 1,024 bytes is in a file of the directory `copy.jsonl.data`, and
`file` is its name. The command replaces neither the file nor the directory.

### Find deleted files

```sh
fsmnt deleted 0 --partition 2 --find report                 # list them
fsmnt deleted disk.img --find report --to ./recovered       # copy them
```

The command works on NTFS, ext, FAT and exFAT. It lists the files whose space no other
file uses now; `--all` adds the rest. Free space does not prove that the content is
still there: another file could have had the space for some time, and an SSD erases it.
Look at each copy before you trust it.

The list also tells how much the filesystem knows about the size and the place of the
content:

- `last`: both are as they were at the deletion.
- `earlier`: they come from an older state in the journal of ext3 or ext4, so the last
  changes can be missing. These drivers clear the inode of a deleted file, and only the
  last files are in the journal.
- `guessed`: a part is a guess. FAT keeps only the start of a file, and the command takes
  the space after it. The copy is wrong if the file had more than one part.

On ext2, Linux keeps the inode of a deleted file, but the name without its inode. So
both are in the list, and nothing connects them. `TargetFilesystem::deleted_files` and
`fsmnt::recover` do the same in a program.

### Copy a disk to an image

```sh
fsmnt image 2 usb-stick.img --verify      # a whole drive
fsmnt image 0 disk.vhdx                   # a virtual disk that grows with its content
fsmnt image 0 efi.vhd --partition 0 --fixed   # one partition, as a VHD with its whole size
fsmnt image evidence.E01 evidence.img     # convert an image
```

The command prints the SHA-256 of the copy. If the disk has bad sectors, it reads
everything around them, puts zeros in their place, and lists them. It never
replaces a file, and the empty parts of a disk need no space in the image. With
`--fixed`, a VHD takes its whole size at once.
`fsmnt::copy_media` does the same in a program.

### Mount

```sh
fsmnt mount ./export Z: --volname Evidence               # a host directory
fsmnt mount ./work Z: --read-write                       # a directory that programs can change
fsmnt mount stick.img Z: --read-write                    # a FAT, exFAT, ext, NTFS or QNX6 image that programs can change
fsmnt mount mac.img Z: --read-write --unproven-writes    # an APFS image; keep a copy of it
fsmnt mount root.img /mnt/root --read-write --repair        # an ext image that nobody closed
fsmnt mount disk.img Z:                                  # an image that is one filesystem
fsmnt mount disk.bin Z: --partition 3                    # one partition of a whole-disk image
fsmnt mount evidence.E01 /mnt/evidence --partition 2
fsmnt mount "C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\Win11-dev.vhdx" Z: --partition 3
fsmnt mount 0 Z: --partition 1                           # a partition of a drive
fsmnt mount sda /mnt/evidence --partition 1
fsmnt mount disk.img /mnt/img --offset 1048576
fsmnt mount disk.img /mnt/img --offset 1M                # the same offset, written for humans
```

**What a volume shows beside the content** — as far as the filesystem has it and the system
can show it:

- On Linux and macOS: the owner, the group, the rights, symbolic and hard links, pipes,
  sockets and device numbers, extended attributes and access lists. Only the user of the mount
  and the administrator reach the volume, and they can read each file in it. The mount has
  `nosuid` and `nodev`, so a program in an image does not get the rights of its owner.
- On Windows: named streams (`file:stream`), security descriptors, and the number of names of a
  file. Dokan passes no requests for links and extended attributes. So a link of a host
  directory shows its target, and one of an image shows an empty file.

**Where the filesystem is** — three answers, identical for an image and a
drive:

- `--partition N` counts non-empty partition-table entries from 0, exactly as
  `fsmnt partitions SOURCE` lists them, and bounds the filesystem to that
  extent.
- `--offset SIZE` opens raw media at a byte offset, for media no partition
  table describes. On a drive the offset is *physical*: it counts from the
  first byte of the drive, past any logical volume the operating system has
  laid over it, so `--volume` is refused alongside it. A **negative** offset
  reverses the relationship — the medium begins that many bytes into the
  filesystem (see
  [Damaged and partial images](#damaged-and-partial-images)).
- `--scan --partition N` counts the filesystems a scan of the media finds
  instead of the entries of any table (see
  [Damaged and partial images](#damaged-and-partial-images)).

With none of them, the source must itself start with a filesystem: an
unpartitioned image or drive is mounted whole, and a partitioned one is
refused by name.

```
error: 0 contains a GPT partition table; select a partition with `--partition N` (see `fsmnt partitions 0`)
```

**Behaviour change:** `mount-device` used to default to partition 0, which on
a modern disk is the EFI system partition. Nothing defaults now — say which
partition you mean.

**Which options apply to which source.** An option used against a source kind
it was not written for is an error naming both — `--raw applies to drives;
disk.bin is a disk image` — rather than being quietly ignored.

| option | directory | image | drive |
|---|:---:|:---:|:---:|
| `--partition N` | – | ✓ | ✓ |
| `--offset SIZE` (or `-SIZE`) | – | ✓ | ✓ |
| `--scan`, `--stride BYTES` | – | ✓ | ✓ |
| `--sector-size BYTES` | – | ✓ | ✓ |
| `--raw`, `--volume ID`, `--member DRIVE:PARTITION` | – | – | ✓ |
| `--fstab [PATH]` | – | ✓ | ✓ |
| `--recovery-password`, `--bek-file` | – | ✓ | ✓ |
| `--fs-root`, `--no-journal-replay`, `--backup-superblock`, `--salvage`, `--best-effort-reads` | – | ✓ | ✓ |
| `--fscrypt-key SPEC` | – | ✓ | ✓ |
| `--volname NAME`, `--fsname NAME` | ✓ | ✓ | ✓ |
| `--detach` | ✓ | ✓ | ✓ |

`--volname` defaults to the directory name, the image file stem, or the drive
model; `--fsname` to `fsmnt-dir` for a directory and to the detected
filesystem (`ntfs`, `fat32`, `extfs`, …) for an image or a drive.

**Reading a drive.** A drive partition is opened through the operating
system's logical view of it by default, which means an OS-unlocked encrypted
volume can be read without supplying its key again.

- `--raw` bypasses that and reads the physical partition members directly.
  Members of a multi-device filesystem are discovered across all host drives
  automatically; add ones outside platform enumeration with
  `--member DRIVE:PARTITION` (repeatable).
- `--volume ID` picks one logical volume when automatic selection is
  ambiguous. `fsmnt partitions DRIVE` prints the IDs in its `VOLUME` column.

**Reassembling a guest's tree.** `--fstab [PATH]` reads the selected root's
`/etc/fstab` (or `PATH`) and composes the child mounts it describes into a
single namespace, attaching them shallow-to-deep so `/boot/efi` lands inside
`/boot`. On a drive the siblings are the partitions of every host drive; in
an image they are the other partitions of the same image — which is the
usual case, since a Linux VM's VHDX carries the whole tree. Sources are
matched by UUID, because the device path a volume had when the system last
ran is not the path it has anywhere else. On a drive the composer needs a
partition ordinal, so `--fstab` does not combine with `--offset` there.

```sh
fsmnt mount linux-vm.vhdx /mnt/guest --partition 2 --fstab
fsmnt mount 0 /mnt/guest --partition 2 --fstab /etc/fstab.forensic
```

**Images.** Raw images, EWF v1/v2 physical evidence (`.E01`/`.Ex01`), legacy
VHD, and VHDX are detected automatically. Pass the first EWF segment; sibling
segments are discovered and decoded as one logical media stream. Fixed,
dynamic, and differencing VHD/VHDX images are decoded by the
repository-native readers; `.avhd` and `.avhdx` checkpoint parents are
resolved from their container locators. Sparse blocks and VHDX log entries
are read or replayed on demand, without attaching the image or writing to any
layer.

### List the files

`fsmnt list` prints the path of each file and directory. Nothing is mounted,
and `--partition`, `--offset`, `--recovery-password` and the other options that
say where the filesystem is are the ones of `mount`.

```sh
fsmnt list disk.vhdx --partition 2              # an image
fsmnt list 0 --partition 2 -o files.txt         # a live drive, into a file
fsmnt list 0 --partition 2 --json               # with sizes, times and file numbers
fsmnt list disk.vhdx --partition 2 --details    # with type, rights, owner, size and time
```

A directory ends with `/`. On NTFS, the command reads the Master File Table in
one pass instead of each directory: a live volume with 8.7 million entries took
about 10 seconds on an NVMe drive. `--all` adds the system files such as `$MFT`,
and the files whose directory is gone; the path of such a file starts with
`<orphan>/`. If the volume is in use, the list can miss the latest changes.

`--details` puts the type and the rights, the owner, the group, the number of names, the
size and the time of the last change before each path. `-` means that the filesystem has
no such value, and `?` that fsmnt does not read it. With `--json`, each event has the
object `details`. This option reads each file by itself, so it is slower.

On Windows, use `--output` and not `>`: PowerShell 5 changes the encoding of
redirected text.

### Damaged and partial images

Acquisitions are not always whole, and the partition table is not always
right. Three things help when the media and its table disagree — and, since
a drive with a wiped table and an image of one are the same forensic
situation, all three work on either.

**Find filesystems the table does not mention.** `fsmnt scan SOURCE` reads
the media once and reports every offset that starts a filesystem, ready to
paste into `--offset`:

```sh
fsmnt scan dump.bin
fsmnt scan dump.bin --stride 512      # search harder: filesystems off a 4 KiB boundary
fsmnt scan 0                          # the same search over a live drive
```

```
   #          OFFSET         SECTOR  TYPE                           SIZE  NOTE
   -               0             0s  GptPartitioned                    -  partition table; list it with `fsmnt partitions`
   0       270532608        528384s  Ext                          3.3 GB  4 backup superblocks (groups 1, 3, 7, 9)
   1       903872512       1765376s  Ext                          2.2 GB  1 backup superblock (group 1)
   2      3625975808       7081984s  Ext                          1.5 GB  5 backup superblocks (groups 1, 3, 5, 7, 9)
```

Each hit is classified with the same probes a mount uses, and the size shown
is what the structure claims for itself. ext scatters backup superblocks
through a filesystem, each stamped with its block group; `scan` folds them
into the filesystem they belong to as corroboration rather than listing them
as separate finds. A backup whose primary is gone — an overwritten partition
front — is reported on its own, naming the offset its filesystem started at,
which is the offset to try. Hits inside a filesystem whose size is known are
suppressed so a multi-gigabyte partition does not report every stray `0xAA55`
in its file data; ext superblocks are exempt, because one inside another
filesystem's claimed extent means the extent is wrong.

A magic number on its own is not enough to call something a start. An ext
primary superblock counts as one only when the group descriptor table that
has to follow it is there and — on any filesystem that carries descriptor
checksums — verifies; a start is then accepted only once the root inode that
descriptor table points at reads as a directory, which is the next thing a
mount does and the one step a journalled copy of blocks 0 and 1 — table and
all — cannot fake. `55 AA` counts as a partition table only when its four
entries describe extents a partitioner could have written. That matters on a
real image: an ext4 journal records whole blocks, so a busy filesystem holds
dozens of pristine-looking copies of its own superblock, and a multi-gigabyte
medium meets a coincidental boot signature every few megabytes. What fails
these tests is still reported, as what it actually is and on one line: the
superblock copies become a single row naming how many there are and the range
they span, and orphan backup superblocks that agree on where their filesystem
began become a single row too. When that computed start falls *before* byte
zero, the row says so — the medium is a slice that begins partway inside a
filesystem, and the bytes in front of it were never acquired.

**Or let the scan stand in for the table — labelled as such.** `partitions
SOURCE --scan` ignores whatever table the media carries and prints a
partition table *reconstructed* from a scan, and `mount SOURCE MOUNTPOINT
--scan --partition N` mounts by that numbering (both take `--stride`; the
numbers in `scan`'s `#` column are the same ones):

```
SYNTHETIC partition table — reconstructed by scanning the media every 4096 bytes for filesystem starts. No table was read from the disk image: sizes are what each filesystem claims for itself, there are no names or type GUIDs, and the numbers hold only for this disk image scanned with this stride.
   #  TYPE (from scan)      SIZE         OFFSET  FILESYSTEM
   0  Ext (scan)          3.3 GB      270532608  Ext
   1  Ext (scan)          2.2 GB      903872512  Ext
   2  Ext (scan)          1.5 GB     3625975808  Ext  TRUNCATED (121 MB missing)
```

The word *synthetic* is deliberate and it follows the data around: the
listing says it, the mount emits a `warn:` line saying which numbering the
ordinal came from, and library callers get it as a typed value —
`ImageLayout::origin` and `DriveLayout::origin` are a `LayoutOrigin`
(`Table`, `BackupTable`, `Scan { stride }`, or `None`), the kind is
`LayoutKind::Scanned`, and a volume opened by ordinal carries
`OpenedImage::layout_origin` / `OpenedPartition::layout_origin` — so nothing
downstream can mistake a scan-built table for one the media carried. A
filesystem the scan knows only from a backup superblock is an entry too, at
the start the copy implies; mounting it produces the `--backup-superblock`
guidance rather than nothing.

**Write offsets the way your notes have them.** `--offset` takes plain bytes,
binary multiples (`K`/`M`/`G`/`T`, or the explicit `KiB`/`MiB`/`GiB`/`TiB`),
decimal ones (`KB`/`MB`/`GB`/`TB`), and sector counts with an `s` suffix.
These all name the same byte:

```sh
fsmnt mount dump.bin Z: --offset 270532608
fsmnt mount dump.bin Z: --offset 258MiB
fsmnt mount dump.bin Z: --offset 528384s     # sectors of --sector-size (512 by default)
```

**The acquisition began inside the filesystem.** Sometimes the medium is not
a container the filesystem sits *in* — it is a slice cut out of one: a single
eMMC partition of an ext4 that spans more of the chip, or a `dd` that started
late. `scan` recognises this from the backup superblocks that survived,
because each one records its own block group and a group's distance from the
start of its filesystem is arithmetic:

```
   -   201326592  Ext (backup only)  3.9 GB  backup superblock of group 5, corroborated by groups 7, 9, 25, 27; the filesystem starts 469762048 bytes before this medium — the image begins inside it; mount with --offset -469762048 --backup-superblock 5 --salvage --best-effort-reads
```

A **negative** `--offset` says exactly that, in the same spellings as a
positive one (`-469762048`, `-448MiB`, `-917504s`): the medium begins that
many bytes into the filesystem. `fsmnt` then presents the whole volume, with
those leading bytes marked *absent* — not zeros, not an end of file, but a
range the evidence never carried — so every structure is addressed at the
offset the filesystem's own geometry names instead of 448 MiB too early. The
alternative, padding a copy of the image with 448 MiB of zeros, works too and
duplicates 7.7 GB of evidence to do it.

```sh
fsmnt mount android_vendor.img X: --offset -469762048 \
    --backup-superblock 5 --salvage --best-effort-reads
```

```
warn: the medium begins 469762048 bytes into this filesystem; those bytes are absent — metadata and files that lived there are gone, and reads into them are served as zeros and counted
…
warn: best-effort reads: 8 MB of the media that was read was not there and came back as zeros — 0 bytes past the end of the source, 8 MB before the start of the medium (the filesystem began before the acquisition), 0 bytes in sectors that failed to read (0 read error(s))
```

On that 7.7 GB vendor image the sweep recovers 48,433 inodes and 539 MB of
file data out of a volume whose primary superblock, group descriptor table
and root directory were all in the 448 MiB nobody acquired. Two of the flags
are not optional here: the primary metadata is absent by construction, so
`--backup-superblock` names a copy that survived, and `--salvage` reaches the
files the lost directory tree pointed at. `--best-effort-reads` is a choice:
without it a read into the absent head fails and says which bytes are absent;
with it those bytes are served as zeros and counted apart from a short dump
and a bad sector, because "never acquired" is a different fact from
"damaged".

Such a filesystem is listed by `partitions --scan` but carries no `#`: there
is no extent on this medium to hand `--partition`, so the row is unnumbered
and its type text names the command that does open it.

**Say what a sector is.** `--sector-size BYTES` (a power of two of at least
512, on `mount`, `partitions`, and `scan`) sets both the unit for an
`s`-suffixed offset and the unit the GPT or MBR is read in. A dump of a 4Kn
drive keeps its GPT header at byte 4096 and counts entry LBAs in 4096-byte
units, so reading it as 512-byte sectors puts every partition at one-eighth
of its real offset — when it finds the table at all. The same applies to a
live 4Kn drive the operating system reports as 512e, or the reverse. Without
the flag, an image tries 512-byte sectors, retries at 4096 if they turn up no
partition table, and says so; a drive uses the geometry it reports.

```
dump.bin: raw image, 512 GB, sector size 4096 (auto-detected)
```

**See what the media is missing.** `fsmnt partitions SOURCE` marks partitions
the file does not fully carry, instead of reporting them as unreadable:

```
   9  android_system           Linux filesystem             3.3 GB      270532608  Ext
  10  android_vendor           Linux filesystem             1.5 GB     3625975808  Ext  TRUNCATED (134 MB missing)
  11  android_cache            Linux filesystem             2.2 GB     5198839808  beyond end of media
```

Mounting one of those still works whenever the front of the filesystem is
there, so the shortfall is stated up front rather than surfacing later as
per-file read errors:

```
warn: filesystem claims 3.32 GB but only 3.32 GB are present in the image (3 MB missing); reads past that point will fail
```

The same warning covers a drive partition when a filesystem claims more than
its partition provides. It is a comparison between what the filesystem's own
superblock says and what the selected window holds — a *missing* tail, not a
corrupt one. When the front is missing too, the mount is refused instead: the
ext driver reads the root directory before reporting success (see
[Read-only guarantees](#read-only-guarantees)), and an offset that lands on a
backup superblock is rejected by name.

**Read what is there, even past the damage.** By default a read that the
source cannot satisfy — a block past the end of a truncated dump, a sector
that errors on a failing drive — fails, and with it the whole file. That is
the right default (zeros are not data), but it makes a file that is 90 %
present entirely uncopyable. `--best-effort-reads` serves such bytes as zeros
instead, so what exists can be copied out, and reports what it substituted
when the mount ends — distinct bytes, each counted once however often the
filesystem re-read them:

```sh
fsmnt mount dump.bin Z: --partition 10 --salvage --best-effort-reads
```

```
warn: best-effort reads are on — data the source cannot provide is served as zeros; a summary follows when the volume is unmounted
…
warn: best-effort reads: 59 MB of the media that was read was not there and came back as zeros — 59 MB past the end of the source, 0 bytes in sectors that failed to read (0 read error(s))
```

On the truncated `android_vendor` above this turns 197 readable salvage
entries into all 402 — the last 121 MB of the partition is simply not in
the file, and now the files that reach into it read with a zero tail rather
than not at all. The window becomes the partition's *declared* extent, so a
filesystem whose data runs past the dump's end can still be walked. On a
device the same flag rides over bad sectors one 512-byte sector at a time.

**A wiped partition table has a backup too.** GPT writes a second header into
the last sector of the disk and the entry array just before it. When the
front of a medium is gone — `dd` over the first sectors, a bootloader
mishap, an acquisition that started late — `partitions` and `--partition`
read the table from that copy (validated by signature, header CRC, and its
own recorded position) and say so:

```
GPT partition table (recovered from the backup header in the last sector; the primary header at the front of the disk image is damaged)
```

A protective MBR whose GPT header at LBA 1 is gone is treated the same way
rather than as an MBR disk with one `0xEE` partition. Only a medium that is
truncated at the end as well loses both copies — and then `scan` still finds
the filesystems themselves.

**Boot sectors have backups too.** FAT32 keeps sectors 0–2 again at sector
6, exFAT keeps its whole 12-sector boot region again at sector 12, and NTFS
mirrors its boot sector into the last sector of the volume. When sector 0
no longer classifies as any filesystem but one of those copies does, `fsmnt`
detects the volume from the copy and opens it through the copy — presented
at sector 0 in memory for the duration of the mount, nothing written — and
says so:

```
warn: primary boot sector is not a valid exFAT boot region; opened through the backup copy at byte 6144 (6144 bytes) — the view reflects that copy
```

FAT12/16 have no backup boot sector, so a damaged one stays unrecoverable
here.

**What fsmnt tells you.** Every departure from a plain open is reported as a
`warn:` line on stderr before the volume appears — a backup boot sector or
superblock standing in for the primary, a journal replayed into the overlay,
replay declined on a dirty volume, salvage mode, best-effort reads, a
synthetic or backup-derived partition table — so a scripted mount's log
records under what conditions the evidence was viewed, even at `-q`. Library
users get the driver's own list from `TargetFilesystem::notices()`, and
everything else through `tracing`. See [Logging](#logging).

**Large files, damaged files.** Files are read in chunks at the position
the OS asks for (every driver implements a positioned read), so copying a
multi-gigabyte file out of an image costs one pass — not one full re-read
per chunk — and an inode that lies about its size (a corrupt one on a
damaged volume can claim petabytes) fails just that read instead of taking
the mounted volume down with an allocation failure.

**Not covered.** A missing segment of an EWF set (`.E02` absent from an
`.E01` chain) still fails at open — the EWF decoder needs every segment.
NTFS's `$MFT` mirror and FAT's second FAT copy are not consulted when the
first copy is damaged, and a damaged FAT12/16 boot sector has no backup.
Directory blocks that are corrupt (rather than missing) fail that listing;
`--salvage` still reaches the files below them on ext.

### Choosing what to expose

`--fs-root SELECTOR` picks which filesystem-owned tree to mount, using one
syntax across formats. Which selectors apply depends on how the format is
organized; an unsupported one is rejected with an error rather than ignored.

| Selector       | Meaning                                  | Accepted by  |
|----------------|------------------------------------------|--------------|
| `default`      | the filesystem's own default root        | all          |
| `top-level`    | the topmost tree, above any default      | Btrfs        |
| `path:PATH`    | by path, e.g. `path:root/snapshot`       | Btrfs        |
| `id:NUMBER`    | by filesystem-assigned id (subvolume id) | Btrfs        |
| `index:NUMBER` | by position in the container             | APFS         |
| `name:NAME`    | by name, e.g. `name:Macintosh HD - Data` | APFS         |
| `role:ROLE`    | by volume role, e.g. `role:data`         | APFS         |

The single-volume formats (NTFS, FAT, exFAT, ext, F2FS, QNX6, BitLocker) take
`default` only; any other selector is rejected at open time with
`filesystem driver "ext" does not support root selector …`, so `--fs-root`
is effectively a Btrfs/APFS option (its `--help` says so).

### Damaged ext metadata: backup superblocks and salvage

ext2/3/4 keep a copy of the superblock, and of the whole group-descriptor
table, in later block groups — with `sparse_super`, in groups 1, 3, 5, 7,
9, 25, 27, 49, 81, … Two flags put those copies to work, and two error
messages point you at them.

```sh
fsmnt mount dump.bin Z: --offset 270532608 --backup-superblock 1
fsmnt mount dump.bin Z: --partition 10 --salvage
fsmnt mount 0 Z: --partition 2 --salvage
```

`--backup-superblock GROUP` opens the volume through group `GROUP`'s copy
instead of the primary at the start — the same escape hatch as
`e2fsck -b`, for a wiped, overwritten, or bad-sectored first block. The
copy is validated before use (it has to name that group and its own
geometry has to place the group where the copy was found), and the
superblock plus the descriptor table that follows it are presented at the
primary locations for the duration of the mount; nothing is written back.
On a `META_BG` filesystem the descriptor blocks are scattered rather than
kept in one backup run, so only the superblock is substituted.

Two messages tell you when to reach for it:

- An offset that lands on a *copy* is refused, and says where the real
  start is — computed from the geometry the copy itself records:

  ```text
  offset 404749312 in "dump.bin" holds an ext backup superblock (block group 1);
  the filesystem starts at offset 270532608 — mount that, or list partitions with …
  ```

- An offset with *nothing* readable at it is probed one block group
  further in, so a destroyed primary is told apart from a wrong offset:

  ```text
  no filesystem at offset 0 in "system.bin", but an ext backup superblock for it
  exists at 134217728 (group 1); retry with `--backup-superblock 1`
  ```

`--salvage` handles the other failure: metadata that is fine, but a
directory tree that is not. mkfs places directories at the end of an
Android system or vendor image, so a truncated dump keeps most file
*content* while losing the tree that names it — and fsmnt otherwise
refuses to mount, because a volume whose root cannot be listed would
present as empty. With `--salvage` it mounts anyway and adds a synthetic
top-level directory:

```text
Z:\.fsmnt-salvage\inode-229      # every in-use inode, by number
Z:\.fsmnt-salvage\inode-105\...  # recovered directories list their real names
```

The entries come from sweeping the inode tables of every readable block
group — regular files and directories that are still linked and not
deleted — and reads go through the ordinary inode path, so extents, block
maps and inline data all behave normally. A block group whose inode table
is past the end of a truncated image simply contributes nothing. The
sweep runs on the first listing of `.fsmnt-salvage`, so a mount that never
opens it costs nothing, and whatever of the real tree still works is
served alongside it as usual.

Both flags are ext-only; another driver rejects them rather than quietly
ignoring the request. They combine with `--partition`, `--offset` and
`--no-journal-replay`.

### File-based encryption (fscrypt / Android FBE)

fscrypt is Linux's per-file encryption — what Android calls FBE: introduced
in Android 7, required for new devices since Android 10, and shared by ext4,
f2fs and UBIFS. It encrypts file *contents* and the
*names* inside encrypted directories, and nothing else: the tree, the
sizes, the timestamps and the block layout are all plaintext, and the
master keys are deliberately not on the volume.

So a `/data` image mounts perfectly well with no keys at all — and that is
the trap. Without them you get:

- names in the kernel's no-key form, `base64url(fscrypt_nokey_name)` —
  byte-for-byte what a kernel `readdir()` shows on a keyless mount, e.g.
  `AAAAAAAAAAArjx7aAMADDNHGcN-v-GWz`;
- an error on every read of an encrypted file, naming the key it wants;
- and, before the volume appears, a census of the keys the volume is
  asking for:

```text
warn: filesystem uses fscrypt (file-based encryption); no keys registered — encrypted
      names appear in the kernel's no-key form and encrypted files cannot be read
warn: fscrypt key identifier 3ea377eeb5b5b06a8dbf7d48fa2c5bc6: v2, AES-256-XTS/AES-256-CTS,
      PAD_16 — NOT registered; e.g. /data/data, /media/0, /system_ce/0 (+41 more)
```

The census walks three levels down from the mounted root (bounded, and
never fatal), which is where Android puts its policies — `data/<pkg>`,
`user_de/0`, `system_ce/0`, `media/0`, `misc_ce/0`, `vendor_ce/0`. Each
line names one distinct policy: its key, its ciphers, its flags
(`IV_INO_LBLK_64`, `DIRECT_KEY`, casefold, sub-block data units), whether
a supplied key covers it, and where it applies.

`--fscrypt-key SPEC` supplies a master key, and repeats:

```sh
fsmnt mount data.img Z: --fscrypt-key @user0-ce.key
fsmnt mount data.img Z: --fscrypt-key 4f2a…8c --fscrypt-key @user10-ce.key
fsmnt mount data.img Z: --fscrypt-key v1:aabbccddeeff0011:@legacy-de.key
```

| spec | meaning |
|---|---|
| `<HEX>` or `v2:<HEX>` | a v2 master key, 16–64 bytes as 32–128 hex digits |
| `v1:<DESCRIPTOR>:<HEX>` | a v1 master key; `DESCRIPTOR` is the 16 hex digits the policy stores, and the key must be 64 bytes |
| `@<PATH>` | in place of `<HEX>` in either form: read the raw key bytes from a file |

A v2 key needs no identifier — the kernel derives the 16-byte identifier
from the key itself (HKDF-SHA512), and so does fsmnt, which is how the
census can tell you whether what you supplied is what the volume wants. A
v1 policy stores an operator-chosen descriptor instead, so a v1 key has to
be told which one it answers to. Keys never appear in a log line: only
their lengths, and the descriptors and identifiers the volume already
stores in the clear.

The workspace's own fscrypt fixture makes the whole loop runnable — its
master keys are SHA-512 of fixed labels:

```sh
python3 -c 'import hashlib,sys; sys.stdout.buffer.write(hashlib.sha512(b"tracium-fscrypt-v2-fixture").digest())' > v2.key
fsmnt mount crates/formats/fs-ext/testdata/ext4-fscrypt.img Z: --fscrypt-key @v2.key
# warn: fscrypt key identifier 3ea377eeb5b5b06a8dbf7d48fa2c5bc6: v2, AES-256-XTS/AES-256-CTS,
#       PAD_16 — registered; e.g. /v2_dir
cat Z:\v2_dir\hello.txt   # "v2 hello"
```

Frankly: these are the raw master keys, not a PIN or a password. On
Android they are the bytes vold hands the kernel keyring, recoverable
from a live rooted device (`keyctl`, `fscryptctl`) or from
`/data/unencrypted/key` plus `/data/misc/vold/user_keys` **only where the
wrapping keymaster is software**. Android 12+ binds those keys to the
TEE or StrongBox, and a TEE-wrapped key cannot be unwrapped from the
image alone — no amount of offline work on the dump will produce it. Where
a device-side unwrap service exists, the underlying parser supports
handing it wrapped blobs; fsmnt's command line does not expose that path.

fscrypt is not an ext4 feature but a VFS one — F2FS, UBIFS and Ceph store
the same policies — so `--fscrypt-key` is written against fscrypt rather
than against ext. The drivers for ext2/3/4 and F2FS use it. A key handed to
any other driver is ignored rather than refused, so one key set can be passed
to a whole-device mount.

### BitLocker

```sh
fsmnt mount bde.img Z: --recovery-password 123456-...-654321
fsmnt mount 0 Z: --partition 2 --bek-file startup.bek
```

Volumes whose protection is suspended unlock via the clear key with no
credentials.

With `--read-write`, the filesystem inside can change, if `fsmnt` can write its format.
Each write is encrypted as Windows does it, and the metadata of BitLocker never changes. A
suspended volume stays suspended, and what you write to it is encrypted like the rest.
`fsmnt` only reads a volume while Windows encrypts or decrypts it. It does not open a
volume that encrypts on write, which is the state of an operating system drive before its
encryption is complete.

### Logging

stdout carries the command's *product* only: the `drives`, `partitions` and
`scan` tables, and the mount lifecycle lines a script may key on (`Volume
mounted at Z:. …`, `Unmounted.`, `Unmounted Z:.`). Warnings and failures go to
stderr by default. `-v` also reports what was detected where, driver notices,
and progress; `-vv` adds every operation served by a mount. Each enabled event
is one line, `level: message key=value`:

```
info: detected Ntfs at offset 316669952 in raw image disk.bin
warn: filesystem claims 1.90 TB but only 1.43 TB are present in the image (471 GB missing); reads past that point will fail
info: mounting ntfs volume at Z:
```

| flag | effect |
|---|---|
| *(none)* | warnings and errors only; no routine logging |
| `-v` | progress and decisions inside the library, each line prefixed with the module it came from (`debug`) |
| `-vv` | plus every operation a mounted volume serves (`trace`) |
| `-q` | errors only |
| `--log-file PATH` | append the same lines to `PATH` as well, without colour |
| `--json` | speak to a program: JSON on stdout, one JSON object per event on stderr (below) |
| `FSMNT_LOG` | `tracing` `EnvFilter` directives (`debug`, `fsmnt_device=trace,info`); overrides `-v`/`-q` |

The flags are global: `fsmnt -v partitions disk.bin` and
`fsmnt partitions disk.bin -v` are the same command. Colour appears only when
stderr is a terminal, and never in the log file. `--log-file` survives
`--detach`, so a mount that failed in the background can still say why.
`fuser` and `ewf` report through the `log` crate; those records arrive in the
same stream under the same filter.

### Machine-readable output (`--json`)

`--json` says the same things to a program. It is global like the flags
above — `fsmnt --json partitions disk.bin` and
`fsmnt partitions disk.bin --json` are the same command — and it changes the
format of both streams, never what is found:

- **stdout carries JSON only.** No tables, no hints, no prose. `drives`,
  `partitions`, `scan` and `unmount` print exactly one document; `mount`
  prints one event per line as it happens (NDJSON), and `list` one line for
  each entry.
- **stderr carries one JSON object per event**, keyed by `level`, with the
  message and any fields flattened alongside it. `-v`/`-q`/`FSMNT_LOG` still
  choose how much is said. `--log-file` keeps its plain-text format: a log
  file is read by a person afterwards.
- **The exit code is unchanged** (0 or 1), and a failure is a stderr line
  with `"level":"ERROR"`. Nothing about it reaches stdout, so stdout is
  always either empty or one valid JSON value.

```console
$ fsmnt --json partitions disk.bin 2>/dev/null
{
  "schema": 1,
  "kind": "partitions",
  "source": { "kind": "image", "path": "disk.bin", "id": null },
  "format": "raw",
  "model": null,
  "size_bytes": 32768,
  "sector_size": 512,
  "sector_size_auto_detected": false,
  "table": "mbr",
  "origin": "table",
  "scan_stride": null,
  "bare_filesystem": null,
  "partitions": [
    {
      "ordinal": 1,
      "name": null,
      "type": "NTFS/HPFS/exFAT",
      "offset": 8192,
      "size_bytes": 24576,
      "missing_bytes": 0,
      "available_bytes": 24576,
      "filesystem": "ntfs",
      "beyond_end": false,
      "truncated": false,
      "head_absent": null,
      "volumes": null
    }
  ]
}
```

`mount` reports its lifecycle instead, one line at a time — the volume is
open, the volume is live, the volume is gone:

```console
$ fsmnt --json mount disk.bin Z: --partition 1 2>/dev/null
{"schema":1,"event":"opened","source":{"kind":"image","path":"disk.bin","id":null},"filesystem":"ntfs","volname":"disk","fsname":"ntfs","offset":8192,"partition":1,"size_bytes":24576,"layout_origin":"table","truncated_by":null,"head_absent":null,"notices":[]}
{"schema":1,"event":"mounted","mountpoint":"Z:","pid":76532,"detached":false}
{"schema":1,"event":"unmounted","mountpoint":"Z:","best_effort":null}
```

`mounted` is the line to wait for: the volume is readable from that point,
and `pid` is the process holding it — the background one under `--detach`,
where the foreground command prints that single line and exits. `detached`
says which of the two it is, so a caller that spawned `fsmnt` knows whether
the pid it just read is the process it is waiting on: `false` for a mount
this command holds until it prints `unmounted`, `true` for one that outlives
it. `notices`
repeats in-band what the driver warned about on stderr (a backup superblock
standing in for the primary, a degraded open), because a program deciding
whether to trust a mount should not have to correlate two streams to find
out. `best_effort` counts what `--best-effort-reads` had to serve as zeros,
split into `missing_bytes`, `absent_bytes`, `errored_bytes` and
`read_errors`, and is `null` when that mode was off and every byte served
was real.

`scan` gives each hit a `mount_command`: the arguments to append to
`fsmnt mount SOURCE MOUNTPOINT`, as a list nobody has to re-quote, and
`null` where there is no way in at all. It is the same command the `NOTE`
column spells out in prose, so a person and a program are told to do the
same thing:

```json
{"offset":201326592,"kind":"ext_backup_superblock","filesystem":"ext","ordinal":null,
 "group":5,"start_before_medium":469762048,
 "note":"backup superblock of group 5, corroborated by groups 7, 9, 25, 27; …",
 "mount_command":["--offset","-469762048","--backup-superblock","5","--salvage","--best-effort-reads"]}
```

**The promise.** Every document and every event carries `"schema": 1`. That
integer is bumped only when a field changes meaning or disappears; adding a
field is not a break, so a reader must ignore keys it does not know. Numbers
are JSON numbers — byte counts, offsets and ordinals, never `1.5 GB` —
enumerations are lowercase (`ntfs`, `gpt`, `backup_table`), and anything
unknown, absent or inapplicable is `null` rather than a missing key: an
ordinal a person sees as `-` is `null`, a size the medium would not state is
`null`, and a drive-only field is `null` for an image. Keys never appear
anywhere in it — not `--fscrypt-key` values, not `BitLocker` passwords.

### Unmounting

Mount commands block for as long as the volume exists. Ctrl+C unmounts and
exits — as do `SIGTERM` and `SIGHUP` on Unix, and closing the console,
logging off, or shutting down on Windows.

From another shell, or from a script, the mountpoint is enough:

```sh
fsmnt unmount Z:                  # `umount` works too
fsmnt unmount /mnt/evidence
```

The volume is released and the blocked mount command returns. On Windows
this also restores a mountpoint directory left behind by a mount process
that was killed: `taskkill /F` is `TerminateProcess`, which no program can
intercept, so the directory keeps a dangling reparse point that reports
"a device which does not exist was specified" for every access until
`fsmnt unmount` clears it.

To mount without a process to babysit, add `--detach` to a mount command.
The mount moves to a background process and the command returns as soon as
the volume is usable, or fails if it does not come up within 30 seconds:

```sh
fsmnt mount disk.img Z: --detach
fsmnt mount evidence.E01 Y: --detach --offset 1048576 --log-file evidence.log
fsmnt unmount Z: && fsmnt unmount Y:
```

The background process has no console to report to, so give it a
`--log-file` — or re-run in the foreground — to see why a mount failed.

## Library

The command line is a thin program over the library. The library is for tools
that work with disks, and each layer works alone:

```rust
use fsmnt::{Disk, MountConfig, SystemVolume};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An image and a drive work in the same way.
    for partition in Disk::image("disk.vhdx").partitions()? {
        println!("{} {:?}", partition.index(), partition.layout().detected);
    }
    let mut volume = Disk::drive("0").open_partition(2)?;
    let hosts = volume.read("Windows/System32/drivers/etc/hosts")?;

    // All files of a live volume, with sizes, disk usage and times.
    let tree = SystemVolume::containing("C:\\")?.open()?.tree()?;

    // Show it as a volume of the system.
    volume.mount("Z:", &MountConfig::new("ntfs", "Evidence"), || {})?;
    Ok(())
}
```

- `Disk::reader` and `Partition::reader` give the decoded bytes, without a
  filesystem. `Disk::writer` and `Partition::writer` can also change them, in a
  raw image, a VHD or a VHDX. `ImageWriter::create` makes such an image, and
  `ImageWriter::create_child` makes one that keeps the changes of another. The
  library does not write to a drive.
- `Volume::from_members` opens a filesystem on several partitions, in any mix of
  drives and images. `Volume::from_reader` opens one in any bytes, such as a
  RAID that `device::AssembledVolume` puts together.
- `ManagedVolume::find` finds the volumes of LVM, Linux software RAID, Windows
  dynamic disks and Storage Spaces on any mix of drives and images, and the
  partitions of these volumes.
- `FsTree` holds all files of a volume. `crates/fsmnt/examples/largest-files.rs` is a disk
  usage program in a few lines.
- `default-features = false` leaves out the mount backends, so that the program
  needs neither FUSE nor Dokan. It also leaves out the formats. Turn on the ones
  that the program needs: `ntfs`, `fat`, `exfat`, `ext`, `apfs`, `btrfs`,
  `f2fs`, `qnx6`, `bitlocker`, `lvm`, `md`, `ldm` and `storage-spaces`.

`fsmnt_vfs::TargetFilesystem` is the trait a mountable filesystem implements,
and `fsmnt_driver_api::DriverRegistry` is the plug-in point — register your own
`FilesystemDriver` alongside or instead of the built-in ones and hand the
registry to `Disk::with_drivers`, `open_device_partition` or `open_image`.

Every way of saying *where* a filesystem is has a matching pair, one for an
image and one for a drive, and both go through the same enumeration — so an
image acquired from a drive and the drive itself number their partitions
identically:

| to say | image | drive |
|---|---|---|
| what is on it | `image_layout` | `drive_layout` |
| what is *really* on it | `scan_image` | `scan_drive` |
| open the N-th table entry | `ImageOpenOptions::with_partition` | `open_device_partition` |
| open the N-th filesystem a scan finds | `ImageOpenOptions::with_scan` | `PartitionOpenOptions::with_scan` |
| open at a byte offset | `ImageOpenOptions::with_offset` | `open_device_at_offset` |
| read the table in 4 KiB sectors | `ImageOpenOptions::with_sector_size` | `PartitionOpenOptions::with_sector_size` |
| compose a guest's fstab | `open_image_with_fstab` | `open_device_partition_with_fstab` |

`image_layout` (and `image_layout_with_options`) returns the same enumeration
the `partitions` command prints, so a listed ordinal is what `with_partition`
takes, and each `LayoutPartition` carries the `missing_bytes` the medium is
short of its declared extent. However a volume was located, the result says
so: `OpenedImage::layout_origin` and `OpenedPartition::layout_origin` are a
`LayoutOrigin` — the media's own table, its GPT backup, a `Scan { stride }`,
or a bare byte offset. `OpenedImage` and `OpenedPartition` also report
`truncated_by`, the bytes the opened filesystem claims that its window does
not hold — `missing_filesystem_bytes` is the same comparison on its own.
Every container implements the object-safe `fsmnt_ImageContainer`
trait, so raw, EWF, VHD, and VHDX readers share one typed virtual-media
boundary. The umbrella open functions return `OpenImageError`, retaining the
failed path, decoded offset, detected layout, and underlying container or
filesystem error.

Diagnostics reach library users through
[`tracing`](https://docs.rs/tracing): every first-party crate emits events —
`debug` for the decisions inside (which table was read and how, which driver
claimed the media, which logical volume was chosen), `info` for progress and
outcomes, `warn` for anything a record has to keep — and none of them prints
to stdout or stderr on its own. Install any subscriber to see them; the CLI's
is in `crates/fsmnt-cli/src/logging.rs`.

## Workspace layout

The root is only a Cargo workspace. Each layer is a crate below `crates/`, and a
program can take the library or only the layers that it needs:

| Crate | Role |
|-------|------|
| `fsmnt` | the library: disks, partitions, volumes, scans and mounts |
| `fsmnt-cli` | the program `fsmnt` |
| `fsmnt-vfs` | the filesystem traits, the file tree, the host-directory backend |
| `fsmnt-device` | the bytes of a disk: partitions, damaged media, volumes over several disks |
| `fsmnt-hostfile` | files and devices of the host that many threads read at the same time |
| `fsmnt-image` | readers for raw, EWF, VHD and VHDX images, and writers for all except EWF |
| `fsmnt-driver-api` | the plug-in point for filesystem drivers |
| `fsmnt-drivers` | the drivers for the formats below |
| `fsmnt-host` | the drives and volumes of this computer |
| `fsmnt-mount` | the mount backends, FUSE and Dokan |
| `fsmnt-proxy` | the privileged read helper and its server |
| `fsmnt-parser-core` | `no_std` parser foundation: reader and error traits, detection, GPT and MBR |
| `fsmnt-testkit` | test readers, fixtures, synthetic block devices |
| `fsmnt-fuzz` | libFuzzer targets ([details](crates/fsmnt-fuzz/README.md)) |
| `crates/formats/*` | the format parsers themselves ([details](crates/formats/README.md)) |

The parsers (`fs-ntfs`, `fs-fat`, `fs-exfat`, `fs-ext`, `fs-apfs`, `fs-btrfs`,
`fs-f2fs`, `fs-qnx6`, `linux-md`, `linux-lvm`, `nt-ldm`, `nt-storage-spaces`,
`nt-bitlocker`, `nt-compression`, `linux-fscrypt`) are `no_std` by default with `std` behind a feature. `linux-fscrypt` is not a
parser but the kernel's file-based-encryption layer, which sits above the
filesystem drivers and is shared by all of them — `fs-ext` and `fs-f2fs`
supply only the glue of their formats. Platform crates self-gate and compile to empty libraries elsewhere,
so a workspace-wide build succeeds on every OS.

## Development

[mise](https://mise.jdx.dev/) installs the tools, and
[prek](https://github.com/j178/prek) installs the git hooks.

```sh
mise install             # Rust, prek, nextest and Python
prek install             # the pre-push hooks

mise run lint            # formatting, Clippy and the layer policy
mise run check-changed   # the lint, and the tests that your changes reach
mise run ci              # every check, before a merge
```

The minimum supported Rust version is the `rust-version` of `Cargo.toml`.
[AGENTS.md](AGENTS.md) holds the rules of this repository.

Git ignores most test fixtures. The `testdata/gen-fixtures.sh` of each crate
generates them, and a test skips itself when its image is absent. The `fs-ext`
tests are the exception: they fail without their images. The tracked fixtures
and the fuzz regressions in `tests/crashes/` always run.

The privately held 2017 Dodge Durango Uconnect image has an opt-in QNX6
regression that enumerates its extended MBR, opens all four Power-Safe
volumes, and reads and fingerprints every file:

```sh
FSMNT_UCONNECT_IMAGE=/path/to/uconnect.bin cargo test --test api qnx6_uconnect
```

### Releasing

Releases are cut by pushing a `v<version>` tag. [CI](.github/workflows/ci.yml)
runs its usual checks on the tag and, alongside them, a `build` job that
produces one archive per platform and keeps them as workflow artifacts. When
that whole run is green, the [release workflow](.github/workflows/release.yml)
downloads the archives and publishes them as the GitHub release for the tag —
which is what `mise use github:napbat/fsmnt` installs. A tag whose checks fail
never ships.

```sh
# 1. bump [workspace.package].version in Cargo.toml, then let Cargo.lock follow
cargo update --workspace
git commit -am "release v0.2.0"
# 2. tag and push — the tag must equal v<version> or CI refuses to build it
git tag v0.2.0
git push origin main v0.2.0
```

A `-rc1`-style suffix publishes a GitHub pre-release, which mise's `latest`
ignores. To exercise the build matrix without releasing, run CI manually
(`gh workflow run ci.yml --ref <branch>`): the `build` job also runs on
`workflow_dispatch` and leaves the archives as workflow artifacts, with no
release created.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at
your option.

Some parsers under `crates/formats/` derive from third-party projects under the
same dual license — notably `fs-ntfs`, which derives from Colin Finck's
[`ntfs`](https://github.com/ColinFinck/ntfs) crate. Their original copyright
notices are preserved in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work shall be dual licensed as above, without any
additional terms or conditions.
