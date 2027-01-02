"""Fill APFS images with the kernel module of linux-apfs-rw, and list what Linux shows.

It runs as root in the guest that `gen-fixtures.sh` starts. Each image has a manifest with a
line for each file, in the order that `readdir` gives:

    path, mode, user, group, links, size, inode, device, times of the last access, change of
    the content and change of the inode, SHA-256 or link target, extended attributes

Paths, targets and attributes are in hexadecimal digits.
"""

import hashlib
import os
import random
import socket
import stat
import subprocess
from pathlib import Path

WORK = Path("/tmp/work")
MOUNT = Path("/tmp/mount")
OUT = Path("/out")
# The module puts this before the names of the attributes.
PREFIX = "osx."


def run(*command: object) -> None:
    """Run a command, and stop if it fails."""
    subprocess.run([str(word) for word in command], check=True)


def noise(seed: int, length: int) -> bytes:
    """Return bytes that are different at each place."""
    return random.Random(seed).randbytes(length)


def fill(root: Path) -> None:
    """Make each kind of file."""
    (root / "hello.txt").write_bytes(b"hello apfs\n")
    (root / "large").write_bytes(noise(1, 300_000))
    (root / "large").chmod(0o4751)
    os.chown(root / "large", 70_000, 80_000)
    os.utime(root / "large", ns=(1_000_000_123, 2_000_000_456))
    os.link(root / "large", root / "hard-link")
    os.symlink("hello.txt", root / "link")
    os.mknod(root / "character", stat.S_IFCHR | 0o600, os.makedev(5, 1))
    os.mknod(root / "block", stat.S_IFBLK | 0o640, os.makedev(200, 70_000))
    os.mkfifo(root / "pipe")
    socket.socket(socket.AF_UNIX).bind(str(root / "socket"))

    attributes = root / "attributes"
    attributes.mkdir()
    (attributes / "small").write_bytes(b"a")
    os.setxattr(attributes / "small", PREFIX + "com.apple.quarantine", b"0081;00000000;Safari;")
    os.setxattr(attributes / "small", PREFIX + "empty", b"")
    (attributes / "fork").write_bytes(b"b")
    os.setxattr(attributes / "fork", PREFIX + "com.apple.ResourceFork", noise(2, 60_000))
    os.setxattr(attributes, PREFIX + "of a directory", b"value")

    names = root / "names"
    names.mkdir()
    for index in range(1200):
        (names / f"Entry-{index:05}-{'n' * (index % 40)}").touch()
    for index in range(0, 1200, 3):
        (names / f"Entry-{index:05}-{'n' * (index % 40)}").unlink()
    (names / "größe-名前").touch()


def attributes_of(path: Path) -> str:
    """Return the attributes as `name=value`, without the prefix of the module."""
    names = sorted(os.listxattr(path, follow_symlinks=False))
    values = ((name, os.getxattr(path, name, follow_symlinks=False)) for name in names)
    return ",".join(
        f"{name.removeprefix(PREFIX).encode().hex()}={value.hex()}" for name, value in values
    )


def describe(path: Path) -> str:
    """Return the line of one file."""
    info = path.lstat()
    content = "-"
    if stat.S_ISLNK(info.st_mode):
        content = os.readlink(os.fsencode(path)).hex()
    elif stat.S_ISREG(info.st_mode):
        content = hashlib.sha256(path.read_bytes()).hexdigest()
    fields = (
        os.fsencode(path.relative_to(MOUNT)).hex(),
        f"{info.st_mode:o}",
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_ino,
        f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}",
        info.st_atime_ns,
        info.st_mtime_ns,
        info.st_ctime_ns,
        content,
        attributes_of(path) or "-",
    )
    return "\t".join(str(field) for field in fields)


def walk(directory: Path) -> list[Path]:
    """Return the files below a directory in the order of `readdir`."""
    found = []
    for name in os.listdir(directory):
        path = directory / name
        found.append(path)
        if path.is_dir() and not path.is_symlink():
            found += walk(path)
    return found


def small_image(name: str, *options: str) -> None:
    """Make an image that Git ignores, for the tests of the parser."""
    file = WORK / f"{name}.img"
    with file.open("wb") as output:
        output.truncate(32 << 20)
    run("mkapfs", *options, file)
    run("mount", "-t", "apfs", "-o", "loop,readwrite", file, MOUNT)
    (MOUNT / "dir").mkdir()
    (MOUNT / "hello.txt").write_bytes(b"hello apfs\n")
    (MOUNT / "dir/large.bin").write_bytes(b"A" * 70_000)
    os.symlink("hello.txt", MOUNT / "link")
    os.setxattr(MOUNT / "hello.txt", PREFIX + "user.note", b"evidence")
    run("umount", MOUNT)
    run("cp", file, OUT)


def image(name: str, *options: str) -> None:
    """Make an image and its manifest."""
    file = WORK / f"{name}.img"
    with file.open("wb") as output:
        output.truncate(64 << 20)
    run("mkapfs", "-L", "a label", *options, file)
    run("mount", "-t", "apfs", "-o", "loop,readwrite", file, MOUNT)
    fill(MOUNT)
    run("umount", MOUNT)
    run("mount", "-t", "apfs", "-o", "loop,ro,noatime", file, MOUNT)
    lines = [describe(path) for path in (MOUNT, *walk(MOUNT))]
    run("umount", MOUNT)
    manifest = WORK / f"{name}.tsv"
    manifest.write_text("\n".join(lines) + "\n", encoding="ascii")
    for made in (file, manifest):
        run("zstd", "--ultra", "-22", "--long=27", "-q", "-f", made, "-o", OUT / f"{made.name}.zst")


def main() -> None:
    """Make the images."""
    WORK.mkdir()
    MOUNT.mkdir()
    run("modprobe", "apfs")
    run("modprobe", "loop")
    image("linux-case-sensitive", "-s")
    image("linux-case-insensitive")
    small_image("apfs", "-s")
    small_image("apfs-case-insensitive")


main()
