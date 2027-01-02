#!/usr/bin/env python3
"""Fills F2FS images with the kernel and lists their files.

`boot-guest.sh` runs this script as root in a virtual machine. An image gets
`<name>.img.zst` if Git tracks it and `<name>.img` if not. `<name>.tsv.zst` has one
line for each file: what the kernel shows after a new mount.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import random
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path

OUT = Path("/out")
NEW_TOOLS = "/opt/f2fs/sbin"
WORK = Path("/tmp/images")
MOUNT = Path("/tmp/mount")

SET_POLICY = 0x800C6613
ADD_KEY = 0xC0506617
GET_XFLAGS = 0x801C581F
SET_XFLAGS = 0x401C5820
SET_FLAGS = 0x40086602
SET_COMPRESSION = 0x4002F516
SHUTDOWN = 0x8004587D
RELEASE_BLOCKS = 0x8008F512
COMPRESS, CASEFOLD = 0x4, 0x4000_0000
GET_EXTENTS = 0xC020660B
NO_SYNC = 2

# The tests know these keys.
KEY = bytes(range(64))
DESCRIPTOR = b"\x01\x23\x45\x67\x89\xab\xcd\xef"
XTS, CTS, CBC128, CTS128, ADIANTUM, HCTR2 = 1, 4, 5, 6, 9, 10
IV_64, IV_32 = 0x08, 0x10
LZO, LZ4, ZSTD, LZO_RLE = 0, 1, 2, 3
ALGORITHMS = {"lzo": LZO, "lz4": LZ4, "zstd": ZSTD, "lzo-rle": LZO_RLE}
ALL_FEATURES = (
    "extra_attr,project_quota,inode_checksum,flexible_inline_xattr,inode_crtime,"
    "lost_found,verity,sb_checksum,casefold,compression,encrypt,quota"
)


def run(*command: object) -> None:
    """Run a command, and show its output only if it fails."""
    words = [str(word) for word in command]
    done = subprocess.run(words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if done.returncode != 0:
        sys.stdout.buffer.write(done.stdout)
        raise SystemExit(f"{words} failed")


def ioctl(path: Path, number: int, argument: bytes) -> bytes:
    """Run an ioctl on a file or a directory."""
    handle = os.open(path, os.O_RDONLY)
    try:
        return fcntl.ioctl(handle, number, argument)
    finally:
        os.close(handle)


def text(seed: int, length: int) -> bytes:
    """Return bytes that compress well but do not repeat exactly."""
    numbers = random.Random(seed)
    line = bytes(numbers.choices(b"abcdefghijklmnop ", k=61))
    lines = (line + b"%07d\n" % (seed * 100_000 + index) for index in range(length // 69 + 1))
    return b"".join(lines)[:length]


def pages(seed: int, length: int) -> bytes:
    """Return blocks that are all different, but need little space in a fixture."""
    line = text(seed, 69)[:61] + b"\n"
    body = (line * 70)[: 4096 - 12]
    blocks = (b"%011d " % (seed * 1_000_000 + index) + body for index in range(length // 4096 + 1))
    return b"".join(blocks)[:length]


def noise(seed: int, length: int) -> bytes:
    """Return bytes that do not compress."""
    return random.Random(seed).randbytes(length)


class Image:
    """An image that is on a loop device, for each of its parts."""

    def __init__(self, name: str, megabytes: int, parts: int = 1) -> None:
        names = [name] if parts == 1 else [f"{name}-{part + 1}" for part in range(parts)]
        self.name = name
        self.files = [WORK / f"{part}.img" for part in names]
        self.loops: list[str] = []
        for file in self.files:
            file.unlink(missing_ok=True)
            with file.open("wb") as output:
                output.truncate(megabytes << 20)

    def attach(self) -> str:
        """Connect the parts to loop devices, and return the first one."""
        for file in self.files:
            loop = subprocess.check_output(["losetup", "--find", "--show", file])
            self.loops.append(loop.decode().strip())
        return self.loops[0]

    def detach(self) -> None:
        """Release the loop devices."""
        for loop in self.loops:
            run("losetup", "--detach", loop)
        self.loops = []

    def format(self, *options: str) -> None:
        """Make the filesystem. `{2}` in an option is the second device."""
        first = self.attach()
        devices = [part.format("", first, *self.loops[1:]) for part in options]
        run("mkfs.f2fs", "-f", "-q", *devices, first)

    def mount(self, options: str = "") -> None:
        """Mount the image."""
        if not self.loops:
            self.attach()
        extra = ["-o", options] if options else []
        run("mount", "-t", "f2fs", *extra, self.loops[0], MOUNT)

    def unmount(self) -> None:
        """Unmount the image."""
        run("umount", MOUNT)
        self.detach()

    def store(self, is_tracked: bool) -> None:
        """Copy the parts to the directory of the fixtures."""
        for file in self.files:
            if is_tracked:
                run("zstd", "-19", "--ultra", "-22", "--long=27", "-q", "-f", file, "-o", OUT / f"{file.name}.zst")
            else:
                run("cp", "--sparse=always", file, OUT / file.name)


def xattrs(path: Path) -> str:
    """Return the extended attributes as `name=value` in hexadecimal digits."""
    names = sorted(os.listxattr(path, follow_symlinks=False))
    values = ((name, os.getxattr(path, name, follow_symlinks=False)) for name in names)
    return ",".join(f"{name.encode().hex()}={value.hex()}" for name, value in values)


def project(path: Path, info: os.stat_result) -> int:
    """Return the project identifier, or 0 for a file that has no such ioctl."""
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        return 0
    try:
        return struct.unpack_from("<4I", ioctl(path, GET_XFLAGS, bytes(28)))[3]
    except OSError:
        return 0


def large_content(path: Path, size: int) -> str:
    """Return the places of the data of a sparse file, and the hash of this data."""
    places = b""
    total = hashlib.sha256()
    with path.open("rb") as file:
        offset = 0
        while offset < size:
            try:
                offset = os.lseek(file.fileno(), offset, os.SEEK_DATA)
            except OSError:
                break
            end = os.lseek(file.fileno(), offset, os.SEEK_HOLE)
            places += struct.pack("<QQ", offset, end - offset)
            total.update(os.pread(file.fileno(), end - offset, offset))
            offset = end
    return (places + total.digest()).hex()


def describe(path: Path, birth: str, is_locked: bool) -> str:
    """Return the line of one file."""
    info = path.lstat()
    content = ""
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(os.fsencode(path)).hex()
    elif stat.S_ISREG(info.st_mode) and info.st_size > 1 << 30:
        content = large_content(path, info.st_size)
    elif stat.S_ISREG(info.st_mode):
        try:
            with path.open("rb") as file:
                content = hashlib.file_digest(file, "sha256").hexdigest()
        except OSError:
            assert is_locked, path
            content = "-"
    fields = (
        os.fsencode(path.relative_to(MOUNT)).hex() or "-",
        f"{info.st_mode:o}",
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_blocks,
        info.st_ino,
        info.st_rdev,
        info.st_atime_ns,
        info.st_mtime_ns,
        info.st_ctime_ns,
        birth,
        project(path, info),
        content or "-",
        xattrs(path) or "-",
    )
    return "\t".join(str(field) for field in fields)


def store_text(name: str, text: str) -> None:
    """Write the compressed manifest."""
    file = WORK / f"{name}.tsv"
    file.write_text(text, encoding="ascii")
    run("zstd", "--ultra", "-22", "-q", "-f", file, "-o", OUT / f"{name}.tsv.zst")


def manifest(name: str, is_locked: bool = False) -> None:
    """Write the list of the files that the kernel shows now."""
    paths = [] if is_locked else [MOUNT]
    for directory, folders, files in os.walk(MOUNT):
        if is_locked and Path(directory) == MOUNT:
            folders[:] = [folder for folder in folders if folder.startswith("crypt-")]
            files = []
        paths.extend(Path(directory, entry) for entry in folders + files)
    births = []
    for start in range(0, len(paths), 500):
        command = ["stat", "--format=%W", *paths[start : start + 500]]
        births += subprocess.check_output(command).decode().split()
    lines = [describe(*item, is_locked) for item in zip(paths, births, strict=True)]
    lines.sort()
    store_text(name, "\n".join(lines) + "\n")


def compress_option(path: Path, algorithm: int, log_cluster: int) -> None:
    """Turn on the compression of an empty file."""
    ioctl(path, SET_FLAGS, struct.pack("<Q", COMPRESS))
    handle = os.open(path, os.O_RDWR)
    fcntl.ioctl(handle, SET_COMPRESSION, struct.pack("<BB", algorithm, log_cluster))
    os.close(handle)


def write(path: Path, data: bytes, offset: int = 0) -> None:
    """Write bytes at an offset, and make the file if it does not exist."""
    handle = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    assert os.pwrite(handle, data, offset) == len(data)
    os.close(handle)


def add_v2_key() -> bytes:
    """Register the key, and return its identifier."""
    argument = struct.pack("<II32x", 2, 0) + struct.pack("<I36x", len(KEY)) + KEY
    buffer = bytearray(argument)
    handle = os.open(MOUNT, os.O_RDONLY)
    fcntl.ioctl(handle, ADD_KEY, buffer)
    os.close(handle)
    return bytes(buffer[8:24])


def add_v1_key() -> None:
    """Register the key for the policies of version 1."""
    spec = struct.pack("<II", 1, 0) + DESCRIPTOR.ljust(32, b"\0")
    ioctl(MOUNT, ADD_KEY, spec + struct.pack("<I36x", len(KEY)) + KEY)


def encrypt_v2(path: Path, identifier: bytes, modes: tuple[int, int], flags: int = 3) -> None:
    """Set a policy of version 2 on an empty directory."""
    path.mkdir()
    ioctl(path, SET_POLICY, struct.pack("<BBBBB3x", 2, *modes, flags, 0) + identifier)


def plain_files(root: Path, scale: int) -> None:
    """Make files of each kind, without compression and encryption."""
    write(root / "empty", b"")
    write(root / "inline", b"inline data\n")
    write(root / "inline-large", text(1, 2900))
    write(root / "one-block", text(2, 4096))
    write(root / "small", text(3, 20_001))
    write(root / "direct-nodes", pages(4, 4_000_000 * scale))
    os.chmod(root / "small", 0o4751)
    os.chown(root / "small", 70_000, 80_000)
    os.utime(root / "small", ns=(1_000_000_123, -5_000_000_877))
    # A block below each of the five node pointers of the inode.
    direct, pointers = 923, 1018
    sparse = (5, direct + 5, direct + pointers + 6, direct + 2 * pointers + 3 * pointers + 7)
    last = direct + 2 * pointers + 2 * pointers * pointers
    for index, block in enumerate((*sparse, last - 9, last + 5 * pointers * pointers + 11)):
        write(root / "sparse", text(10 + index, 5000), block * 4096 + 100)
    os.truncate(root / "sparse", (last + 6 * pointers * pointers) * 4096 + 77)
    os.link(root / "small", root / "hard-link")
    os.symlink("inline", root / "link")
    os.symlink("x" * 3000, root / "link-long")
    os.symlink("y" * 4000, root / "link-block")
    os.mknod(root / "character", stat.S_IFCHR | 0o600, os.makedev(5, 1))
    os.mknod(root / "block", stat.S_IFBLK | 0o640, os.makedev(300, 70_000))
    os.mkfifo(root / "fifo")
    socket.socket(socket.AF_UNIX).bind(str(root / "socket"))

    attributes = root / "attributes"
    attributes.mkdir()
    write(attributes / "inline", b"a")
    os.setxattr(attributes / "inline", "user.short", b"value")
    os.setxattr(attributes / "inline", "security.test", b"\0\1\2")
    write(attributes / "node", text(20, 9000))
    os.setxattr(attributes / "node", "user.large", text(21, 2500))
    os.setxattr(attributes / "node", "trusted.more", text(22, 700))
    os.setxattr(attributes / "node", "user.empty", b"")
    access = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", *entry)
        for entry in ((1, 6, 0xFFFFFFFF), (2, 4, 1234), (4, 4, 0xFFFFFFFF), (8, 5, 99),
                      (16, 7, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF))
    )
    os.setxattr(attributes / "node", "system.posix_acl_access", access)
    os.setxattr(attributes, "system.posix_acl_default", access)

    names = root / "names"
    names.mkdir()
    for index in range(480 * scale):
        write(names / f"entry-{index:05}-{'n' * (index % 40)}", b"")
    for index in range(0, 480 * scale, 3):
        os.unlink(names / f"entry-{index:05}-{'n' * (index % 40)}")
    write(names / ("l" * 255), b"long")
    write(names / "größe-名前", b"unicode")


def special_files(root: Path) -> None:
    """Make the files that need features of the volume."""
    for name, algorithm in ALGORITHMS.items():
        folder = root / f"compressed-{name}"
        folder.mkdir()
        for log_cluster in (2, 4):
            path = folder / f"cluster-{log_cluster}"
            write(path, b"")
            compress_option(path, algorithm, log_cluster)
            # Text, a cluster of zeros, noise that stays as it is, a hole.
            write(path, text(30 + log_cluster, 150_000))
            write(path, bytes(70_000), 200_704)
            write(path, noise(31, 20_000), 524_288)
            write(path, text(32, 70_001), 786_432)
    released = root / "compressed-lz4" / "released"
    write(released, b"")
    compress_option(released, LZ4, 2)
    write(released, text(33, 100_000))
    os.sync()
    ioctl(released, RELEASE_BLOCKS, bytes(8))

    folder = root / "casefold"
    folder.mkdir()
    ioctl(folder, SET_FLAGS, struct.pack("<Q", CASEFOLD))
    for name in ("MixedCase.TXT", "GROSSE-Straße", "Ünïcode", "Σίσυφος"):
        write(folder / name, name.encode())
    for index in range(100):
        write(folder / f"File-{index:04}", b"")

    folder = root / "project"
    folder.mkdir()
    flags = struct.pack("<5I8x", 0x200, 0, 0, 4711, 0)
    ioctl(folder, SET_XFLAGS, flags)
    write(folder / "member", b"project")

    write(root / "verity", text(40, 30_000))
    run("fsverity", "enable", root / "verity")


def fill_encrypted(folder: Path) -> None:
    """Make a few files in an encrypted directory."""
    write(folder / "secret.txt", b"a secret\n")
    write(folder / "Large", text(50, 5_000))
    write(folder / ("n" * 195), b"")
    os.symlink("../a/target", folder / "link")
    (folder / "below").mkdir()
    write(folder / "below" / "file", b"")
    os.setxattr(folder / "Large", "user.note", b"not encrypted")


def encrypted_files(root: Path) -> None:
    """Make an encrypted directory for each policy."""
    identifier = add_v2_key()
    add_v1_key()
    policies = {
        "v2": ((XTS, CTS), 3),
        "v2-iv64": ((XTS, CTS), 3 | IV_64),
        "v2-iv32": ((XTS, CTS), 3 | IV_32),
        "v2-adiantum": ((ADIANTUM, ADIANTUM), 3),
        "v2-essiv": ((CBC128, CTS128), 0),
        "v2-casefold": ((XTS, CTS), 3),
    }
    folders = []
    for name, (modes, flags) in policies.items():
        folder = root / f"crypt-{name}"
        encrypt_v2(folder, identifier, modes, flags)
        folders.append(folder)
    ioctl(root / "crypt-v2-casefold", SET_FLAGS, struct.pack("<Q", CASEFOLD))
    folder = root / "crypt-v1"
    folder.mkdir()
    ioctl(folder, SET_POLICY, struct.pack("<BBBB", 0, XTS, CTS, 1) + DESCRIPTOR)
    folders.append(folder)
    for folder in folders:
        fill_encrypted(folder)
    for index in range(100):
        write(root / "crypt-v2" / "below" / f"many-{index}", b"")
    path = root / "crypt-v2-iv64" / "compressed"
    write(path, b"")
    compress_option(path, ZSTD, 2)
    write(path, text(52, 40_000))


def tree(image: Image, is_tracked: bool, scale: int) -> None:
    """Fill an image with each kind of file, and list it with and without keys."""
    image.mount("compress_chksum,compress_mode=fs,compress_algorithm=lz4,prjquota")
    for make in (lambda: plain_files(MOUNT, scale), lambda: special_files(MOUNT),
                 lambda: encrypted_files(MOUNT)):
        make()
    image.unmount()
    image.store(is_tracked)
    image.mount("ro,noatime")
    manifest(f"{image.name}-locked", is_locked=True)
    add_v2_key()
    add_v1_key()
    image.unmount()
    image.mount("ro,noatime")
    add_v2_key()
    add_v1_key()
    manifest(image.name)
    image.unmount()


def fill_names(folder: Path) -> None:
    """Make names of several lengths, without content that does not compress."""
    for name in ("a", "Exactly-16-bytes", "one-more-than-16b", "n" * 195, "m" * 255):
        write(folder / name, b"")
    os.symlink("../a/target", folder / "link")
    (folder / "below").mkdir()
    write(folder / "below" / "file", b"")


def hctr2_image() -> None:
    """Make directories with names in AES-256-HCTR2, as newer Android phones have them."""
    image = Image("hctr2", 64)
    image.format("-O", "extra_attr,casefold,encrypt", "-C", "utf8")
    image.mount()
    identifier = add_v2_key()
    for name, flags in {"hctr2": 3, "hctr2-iv64": IV_64, "hctr2-iv32": IV_32}.items():
        folder = MOUNT / f"crypt-{name}"
        encrypt_v2(folder, identifier, (XTS, HCTR2), flags)
        fill_names(folder)
    folder = MOUNT / "crypt-hctr2-casefold"
    encrypt_v2(folder, identifier, (XTS, HCTR2), 3 | IV_64)
    ioctl(folder, SET_FLAGS, struct.pack("<Q", CASEFOLD))
    fill_names(folder)
    write(folder / "content", b"a secret\n")
    image.unmount()
    image.store(is_tracked=True)
    image.mount("ro,noatime")
    manifest("hctr2-locked", is_locked=True)
    image.unmount()
    image.mount("ro,noatime")
    add_v2_key()
    manifest("hctr2")
    image.unmount()


def unclean(name: str, options: tuple[str, ...], is_tracked: bool) -> None:
    """Stop a volume after changes that only `fsync` made permanent."""
    image = Image(name, 64)
    image.format(*options)
    image.mount()
    synced = MOUNT / "synced"
    synced.mkdir()
    write(synced / "grows", text(60, 10_000))
    write(synced / "shrinks", pages(61, 5_000_000))
    write(synced / "was-inline", b"short")
    write(synced / "becomes-inline", text(62, 9000))
    write(synced / "attribute", b"x")
    write(synced / "moves", b"moves")
    write(synced / "mode", b"mode")
    write(synced / "sparse", b"start")
    os.sync()

    def sync_file(path: Path, is_data_only: bool = False) -> None:
        handle = os.open(path, os.O_RDWR)
        (os.fdatasync if is_data_only else os.fsync)(handle)
        os.close(handle)

    write(synced / "grows", pages(63, 2_000_000), 8192)
    sync_file(synced / "grows")
    write(synced / "grows", text(64, 8192), 8192 + 2_000_000 // 4096 * 4096 + 4096)
    sync_file(synced / "grows", is_data_only=True)
    os.truncate(synced / "shrinks", 1_000_000)
    sync_file(synced / "shrinks")
    write(synced / "was-inline", text(65, 20_000))
    sync_file(synced / "was-inline")
    os.truncate(synced / "becomes-inline", 0)
    write(synced / "becomes-inline", b"now short")
    sync_file(synced / "becomes-inline")
    os.setxattr(synced / "attribute", "user.new", text(66, 2000))
    sync_file(synced / "attribute")
    os.chmod(synced / "mode", 0o600)
    os.utime(synced / "mode", ns=(1, 2))
    sync_file(synced / "mode")
    # A block below an indirect node that the checkpoint does not have.
    write(synced / "sparse", text(67, 5000), 4_000 * 4096)
    sync_file(synced / "sparse")
    for index in range(30):
        write(synced / f"new-{index:02}", text(70 + index, 300 * index))
        sync_file(synced / f"new-{index:02}")
    write(synced / "new-large", pages(68, 6_000_000))
    sync_file(synced / "new-large")
    # The name belongs to another file at the end.
    for content in (b"first", b"second file"):
        (synced / "again").unlink(missing_ok=True)
        write(synced / "again", content)
        sync_file(synced / "again")
    write(synced / "not-permanent", b"lost")
    write(synced / "new-00", b"lost too")
    ioctl(MOUNT, SHUTDOWN, struct.pack("<I", NO_SYNC))
    image.unmount()
    image.store(is_tracked)
    image.mount()
    image.unmount()
    image.mount("ro,noatime")
    manifest(name)
    image.unmount()


def place(path: Path) -> int:
    """Return the address of the first block of a file in the volume."""
    request = struct.pack("<QQIIII", 0, 1 << 40, 0, 0, 1, 0) + bytes(56)
    return struct.unpack_from("<Q", ioctl(path, GET_EXTENTS, request), 40)[0]


def several_devices(is_tracked: bool) -> None:
    """Fill a volume over two devices."""
    image = Image("devices", 64, parts=2)
    image.format("-c", "{2}")
    image.mount()
    # Linux prefers the first device for node blocks. They get to the second one only if
    # the first one is full, but Linux keeps a reserve there until other space is free.
    filler = bytes([1]) * (2 << 20)
    fillers = []
    for index in range(200):
        fillers.append(MOUNT / f"filler-{index}")
        try:
            fillers[-1].write_bytes(filler)
        except OSError:
            break
    os.sync()
    for path in fillers:
        if place(path) >= 64 << 20:
            path.unlink()
    os.sync()
    for index in range(200, 210):
        fillers.append(MOUNT / f"filler-{index}")
        write(fillers[-1], filler)
    os.sync()
    for index in range(8):
        write(MOUNT / f"file-{index}", pages(80 + index, 800_000))
    os.sync()
    handle = os.open(MOUNT / "synced", os.O_RDWR | os.O_CREAT, 0o644)
    # Each `fsync` writes a node block, and a segment has 512.
    for index in range(560):
        os.pwrite(handle, b"%d" % index, 0)
        os.fsync(handle)
    os.close(handle)
    for path in fillers:
        path.unlink(missing_ok=True)
    os.sync()
    for loop in image.loops:
        os.system(f"blockdev --flushbufs {loop}")
    image.unmount()
    image.store(is_tracked)
    image.mount("ro,noatime")
    manifest(image.name)
    image.unmount()


def other_block_size(name: str, features: str, is_tracked: bool) -> None:
    """Make an image with blocks of 16 KiB, which this kernel cannot mount."""
    source = Path("/tmp", name)
    source.mkdir()
    write(source / "inline", b"inline data\n")
    write(source / "inline-large", text(1, 14_000))
    write(source / "large", pages(2, 18_000_000))
    (source / "names").mkdir()
    for index in range(480):
        write(source / "names" / f"entry-{index}", b"")
    os.symlink("inline", source / "link")
    for path in (source, *source.rglob("*")):
        os.utime(path, (1_700_000_000, 1_700_000_000), follow_symlinks=False)
    image = Image(name, 256)
    options = ("-b", "16384", "-O", f"extra_attr,inode_checksum,sb_checksum{features}")
    run(f"{NEW_TOOLS}/mkfs.f2fs", "-f", "-q", *options, image.attach())
    run(f"{NEW_TOOLS}/sload.f2fs", "-P", "-f", source, image.loops[0])
    image.detach()
    image.store(is_tracked)
    run("mount", "--bind", source, MOUNT)
    manifest(image.name)
    run("umount", MOUNT)


def read_only_image() -> None:
    """Make a compressed image with the read-only feature, as Android does."""
    source = Path("/tmp/read-only")
    source.mkdir()
    for index in range(6):
        write(source / f"library-{index}.so", text(90 + index, 90_000))
    write(source / "other.txt", text(97, 10_000))
    image = Image("read-only", 64)
    image.format("-O", "ro,extra_attr,compression")
    run(f"{NEW_TOOLS}/sload.f2fs", "-P", "-c", "-r", "-a", "lz4", "-L", "2", "-i", "so", "-f", source,
        image.loops[0])
    image.detach()
    image.store(is_tracked=True)
    image.mount("ro")
    manifest(image.name)
    image.unmount()


def zoned_device() -> None:
    """Fill a volume on a zoned device."""
    run("modprobe", "null_blk", "nr_devices=0")
    device = Path("/sys/kernel/config/nullb/zoned")
    if not Path("/sys/kernel/config/nullb").exists():
        run("mount", "-t", "configfs", "none", "/sys/kernel/config")
    device.mkdir()
    for key, value in {"size": 1024, "zoned": 1, "zone_size": 4, "zone_nr_conv": 32,
                       "memory_backed": 1, "blocksize": 4096, "power": 1}.items():
        (device / key).write_text(str(value))
    node = "/dev/zoned"
    run("mkfs.f2fs", "-f", "-q", "-m", node)
    run("mount", "-t", "f2fs", node, MOUNT)
    plain_files(MOUNT, 2)
    run("umount", MOUNT)
    run("dd", f"if={node}", f"of={OUT}/zoned.img", "bs=1M", "conv=sparse")
    run("mount", "-t", "f2fs", "-o", "ro,noatime", node, MOUNT)
    manifest("zoned")
    run("umount", MOUNT)


def main() -> None:
    """Make the images."""
    WORK.mkdir()
    MOUNT.mkdir()
    run("modprobe", "f2fs")
    run("modprobe", "loop")
    if "--hctr2" in sys.argv:
        hctr2_image()
        return
    image = Image("features", 64)
    image.format("-O", ALL_FEATURES, "-C", "utf8")
    tree(image, is_tracked=True, scale=1)
    unclean("unclean", ("-O", "extra_attr,inode_checksum"), is_tracked=True)
    several_devices(is_tracked=True)
    other_block_size("block-16k", "", is_tracked=True)
    read_only_image()
    if "--large" in sys.argv:
        image = Image("large", 1024)
        image.format("-i", "-O", ALL_FEATURES, "-C", "utf8")
        tree(image, is_tracked=False, scale=20)
        unclean("unclean-plain", (), is_tracked=False)
        image = Image("plain", 300)
        image.format("-l", "a label")
        image.mount("noinline_xattr,noinline_data,noinline_dentry")
        plain_files(MOUNT, 5)
        image.unmount()
        image.store(is_tracked=False)
        image.mount("ro,noatime")
        manifest("plain")
        image.unmount()
        other_block_size("block-16k-packed", ",packed_ssa", is_tracked=False)
        zoned_device()


main()
