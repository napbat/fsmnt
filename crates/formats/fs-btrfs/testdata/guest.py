"""Runs in the guest: makes volumes with the kernel, or checks what the writer did.

`/out/<name>/` has the devices of a volume, `0.img.zst` and so on, and the lists of its files:
`<subvolume>.txt` with one line for each path.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

OUT = Path("/out")
WORK = Path("/tmp/work")
MOUNT = Path("/tmp/mount")

FICLONERANGE = 0x4020940D
MIB = 1 << 20

# The name, the number of devices, the arguments of mkfs.btrfs, and the mount options.
VOLUMES = [
    ("default", 1, ["--nodesize", "16k"], "compress=zstd"),
    ("small-nodes", 1, ["--nodesize", "4k", "--csum", "xxhash"], "compress=lzo"),
    ("large-nodes", 1, ["--nodesize", "64k", "-m", "single"], "compress=zlib"),
    ("mixed", 1, ["--mixed", "--nodesize", "4k"], "compress-force=zstd"),
    (
        "old",
        1,
        ["-O", "^no-holes,^skinny-metadata,^free-space-tree,^extref", "--nodesize", "8k"],
        "space_cache=v1",
    ),
    ("holes", 1, ["-O", "^no-holes", "--nodesize", "16k"], "compress=zstd"),
    ("groups", 1, ["-O", "block-group-tree", "--nodesize", "32k"], "noatime"),
    ("quota", 1, ["-O", "quota"], "noatime"),
    ("raid1", 2, ["-d", "raid1", "-m", "raid1", "--csum", "blake2"], "compress=zstd"),
    ("raid0", 3, ["-d", "raid0", "-m", "raid1c3", "--csum", "sha256"], "noatime"),
    ("raid10", 4, ["-d", "raid10", "-m", "raid1c4", "--nodesize", "4k"], "compress=lzo"),
    ("raid1c3", 4, ["-d", "raid1c3", "-m", "raid10"], "noatime"),
    ("dup", 1, ["-d", "dup", "-m", "dup", "--nodesize", "8k"], "noatime"),
    ("striped", 2, ["-d", "single", "-m", "raid0"], "nodatacow"),
]


def run(*command: object) -> str:
    """Run a command, and show its output if it fails."""
    start = time.monotonic()
    words = [str(word) for word in command]
    done = subprocess.run(words, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if time.monotonic() - start > 2:
        print("slow", words, time.monotonic() - start, flush=True)
    if done.returncode != 0:
        print(done.stdout)
        raise SystemExit(f"{words} failed")
    return done.stdout


def describe(root: Path, path: Path) -> str:
    """Return one line of the list for a path."""
    status = path.lstat()
    content = b""
    if stat.S_ISLNK(status.st_mode):
        content = os.readlink(os.fsencode(path))
    elif stat.S_ISREG(status.st_mode):
        content = path.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    names = sorted(os.listxattr(path, follow_symlinks=False))
    attributes = ",".join(
        f"{name}={hashlib.sha256(os.getxattr(path, name, follow_symlinks=False)).hexdigest()[:16]}"
        for name in names
        if name.startswith("user.")
    )
    modified = f"{status.st_mtime_ns // 10**9}.{status.st_mtime_ns % 10**9}"
    links = 1 if stat.S_ISDIR(status.st_mode) else status.st_nlink
    name = "/" + str(path.relative_to(root)) if path != root else ""
    owner = f"{status.st_uid}:{status.st_gid}"
    mode = f"{stat.S_IMODE(status.st_mode):o}"
    return f"{mode} {owner} {modified} {links} {len(content)} {digest} [{attributes}] {name}"


def describe_subvolume(root: Path) -> list[str]:
    """Return the lines of a subvolume, without the ones below it."""
    lines = [describe(root, root)]
    for directory, directories, files in os.walk(root):
        place = Path(directory)
        # The root of a subvolume has the number 256, and a name without one has 2.
        directories[:] = [name for name in directories if (place / name).lstat().st_ino > 256]
        lines += [describe(root, place / name) for name in directories + files]
    return sorted(lines)


class Volume:
    """A volume on loop devices."""

    def __init__(self, name: str, options: str) -> None:
        """Get the devices of a volume."""
        self.name, self.options = name, options
        self.images = sorted(WORK.glob("*.img"))
        self.loops: list[str] = []

    def __enter__(self) -> Volume:
        """Mount the top level."""
        for image in self.images:
            self.loops.append(run("losetup", "--find", "--show", image).strip())
        devices = ",".join(f"device={loop}" for loop in self.loops)
        options = f"subvolid=5,{devices},{self.options}"
        run("mount", "-t", "btrfs", "-o", options, self.loops[0], MOUNT)
        return self

    def __exit__(self, *_error: object) -> None:
        """Unmount, and free the loop devices."""
        run("umount", MOUNT)
        for loop in self.loops:
            run("losetup", "--detach", loop)
        run("btrfs", "device", "scan", "--forget")

    def check(self) -> None:
        """Run `btrfs check` on the devices, which are not mounted."""
        loops = [run("losetup", "--find", "--show", image).strip() for image in self.images]
        run("btrfs", "device", "scan", *loops)
        for mode in ("original", "lowmem"):
            output = run("btrfs", "check", "--readonly", "--mode", mode, loops[0])
            output += run("btrfs", "check", "--readonly", "--check-data-csum", loops[0])
            if re.search("error|mismatch|wrong|missing|invalid", output.replace("no error", "")):
                print(output)
        for loop in loops:
            run("losetup", "--detach", loop)
        run("btrfs", "device", "scan", "--forget")


def subvolumes() -> dict[int, Path]:
    """Return the subvolumes of the mounted volume."""
    found = {5: MOUNT}
    for line in run("btrfs", "subvolume", "list", MOUNT).splitlines():
        words = line.split(" ", 8)
        found[int(words[1])] = MOUNT / words[8]
    return found


def write_lists(name: str) -> None:
    """Write the lists of all subvolumes."""
    for old in (OUT / name).glob("*.txt"):
        old.unlink()
    for number, root in subvolumes().items():
        lines = describe_subvolume(root)
        (OUT / name / f"{number}.txt").write_text("\n".join(lines) + "\n")


def text(seed: int, length: int) -> bytes:
    """Return bytes that compress well."""
    line = b"%d line of a text " % seed
    return b"".join(line + b"%d\n" % index for index in range(length // len(line) + 1))[:length]


def noise(seed: int, length: int) -> bytes:
    """Return bytes that do not compress."""
    return random.Random(seed).randbytes(length)


def clone(source: Path, target: Path, offset: int, length: int, place: int) -> None:
    """Share a part of a file with another one."""
    with source.open("rb") as old, target.open("r+b") as new:
        argument = struct.pack("=qQQQ", old.fileno(), offset, length, place)
        fcntl.ioctl(new.fileno(), FICLONERANGE, argument)


def fill(root: Path, seed: int) -> None:
    """Make files of all kinds."""
    numbers = random.Random(seed)
    for index in range(12):
        directory = root / f"d{index % 3}"
        directory.mkdir(exist_ok=True)
        data = text(index, numbers.randrange(300_000))
        (directory / f"text{index}").write_bytes(data)
        (directory / f"noise{index}").write_bytes(noise(index, numbers.randrange(200_000)))
        (directory / f"small{index}").write_bytes(text(index, numbers.randrange(1, 2000)))
    for index in range(150):
        (root / "d1" / f"n{index}").write_bytes(b"x" * index)
    with (root / "sparse").open("wb") as file:
        for place in (0, 100_000, 1_000_000, 5_000_001):
            file.seek(place)
            file.write(noise(place, 9000))
        file.truncate(7_000_000)
    with (root / "space").open("wb") as file:
        os.posix_fallocate(file.fileno(), 0, 400_000)
        file.seek(50_000)
        file.write(text(1, 60_000))
    run("fallocate", "--keep-size", "--length", 300_000, root / "d2" / "small2")
    (root / "in-place").touch()
    run("chattr", "+C", root / "in-place")
    with (root / "in-place").open("wb") as file:
        file.write(noise(3, 500_000))
    for index in range(4):
        source = root / "d0" / f"noise{index * 3}"
        size = source.stat().st_size // 4096 * 4096
        target = root / f"shared{index}"
        target.write_bytes(noise(index, 100_000))
        if size > 8192:
            clone(source, target, 4096, size - 4096, 8192)
            clone(target, target, 8192, 4096, 65_536)
    for index in range(40):
        os.link(root / "d1" / "n7", root / f"link{index} {'y' * 60}")
    os.symlink("a target " * 20, root / "symlink")
    for index in range(6):
        os.setxattr(root / "d0" / "text0", f"user.a{index}", noise(index, 200 * index))
    subprocess.run(["sync"], check=True)


def change(root: Path, seed: int) -> None:
    """Change files that the writer changed before."""
    numbers = random.Random(seed)
    device = root.stat().st_dev
    states = ((path, path.lstat()) for path in sorted(root.rglob("*")))
    files = [p for p, state in states if stat.S_ISREG(state.st_mode) and state.st_dev == device]
    for path in numbers.sample(files, min(len(files), 60)):
        kind = numbers.randrange(4)
        if kind == 0:
            path.unlink()
        elif kind == 1:
            os.truncate(path, numbers.randrange(50_000))
        else:
            with path.open("r+b") as file:
                file.seek(numbers.randrange(100_000))
                file.write(text(seed, numbers.randrange(100_000)))
    new = root / f"linux{seed}"
    new.mkdir()
    fill(new, seed)


def change_until_full(name: str, root: Path, seed: int) -> None:
    """Change files. Only a small volume of the writer can become full."""
    try:
        change(root, seed)
    except OSError as error:
        if error.errno != errno.ENOSPC or not name.startswith("own-"):
            raise
        run("btrfs", "filesystem", "sync", MOUNT)
        print(name, "is full:", run("btrfs", "filesystem", "df", MOUNT))


def copy_in(name: str) -> None:
    """Copy the devices of a volume to the memory of the guest."""
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    for image in (OUT / name).glob("*.img.zst"):
        run("zstd", "--decompress", "--quiet", image, "-o", WORK / image.stem)


def copy_out(name: str) -> None:
    """Copy the devices back."""
    for image in WORK.glob("*.img"):
        target = OUT / name / f"{image.name}.zst"
        run("zstd", "-1", "--force", "--quiet", image, "-o", target)


def make() -> None:
    """Make all volumes."""
    for seed, (name, count, arguments, options) in enumerate(VOLUMES):
        shutil.rmtree(WORK, ignore_errors=True)
        WORK.mkdir()
        for index in range(count):
            with (WORK / f"{index}.img").open("wb") as file:
                file.truncate(512 * MIB)
        run("mkfs.btrfs", "--force", *arguments, *sorted(WORK.glob("*.img")))
        (OUT / name).mkdir()
        with Volume(name, options):
            fill(MOUNT, seed)
            run("btrfs", "subvolume", "snapshot", MOUNT, MOUNT / "snapshot")
            run("btrfs", "subvolume", "create", MOUNT / "sub")
            fill(MOUNT / "sub", seed + 50)
            run("btrfs", "subvolume", "snapshot", MOUNT / "sub", MOUNT / "second")
            run("btrfs", "subvolume", "snapshot", "-r", MOUNT, MOUNT / "frozen")
            (MOUNT / "d0" / "text0").write_bytes(text(9, 9000))
            shutil.rmtree(MOUNT / "snapshot" / "d2")
            write_lists(name)
        copy_out(name)
        print(name, "is ready")


def compare(name: str) -> bool:
    """Compare the files with the lists of the writer."""
    found_lists = {path.stem for path in (OUT / name).glob("*.txt")}
    same = found_lists == {str(number) for number in subvolumes()}
    if not same:
        print(name, "has other subvolumes:", found_lists, subvolumes())
    for number, root in subvolumes().items():
        expected = (OUT / name / f"{number}.txt").read_text().splitlines()
        found = describe_subvolume(root)
        if sorted(expected) != found:
            same = False
            print(name, number, "differs:")
            for line in sorted(set(expected) ^ set(found))[:10]:
                print("   ", "expected" if line in expected else "found   ", line)
    return same


def scrub(name: str) -> bool:
    """Read all data and all copies."""
    output = run("btrfs", "scrub", "start", "-B", MOUNT)
    if "no errors found" in output:
        return True
    print(name, output)
    return False


def check() -> None:
    """Check all volumes, and change them."""
    good = True
    names = [name for name, *_ in VOLUMES]
    options = {name: options for name, _, _, options in VOLUMES}
    names += sorted(path.name for path in OUT.glob("own-*"))
    for seed, name in enumerate(names):
        copy_in(name)
        volume = Volume(name, options.get(name, "noatime"))
        volume.check()
        with volume:
            same = compare(name) and scrub(name)
            for root in subvolumes().values():
                if root.name != "frozen":
                    change_until_full(name, root, seed + 100)
            run("btrfs", "subvolume", "snapshot", MOUNT, MOUNT / "last")
            run("btrfs", "filesystem", "sync", MOUNT)
            same = scrub(name) and same
            write_lists(name)
        volume.check()
        copy_out(name)
        print(name, "is good" if same else "is WRONG", flush=True)
        good = good and same
    log = run("dmesg")
    for line in log.splitlines():
        if re.search(r"BTRFS.*(error|warning|critical)|WARNING: CPU|BUG:", line):
            print(line)
            # Linux warns about the old space cache.
            good = good and "BTRFS warning" in line
    if not good:
        sys.exit(1)


def main() -> None:
    """Run one step."""
    run("dmesg", "--console-level", "1")
    run("modprobe", "--all", "loop", "btrfs")
    MOUNT.mkdir()
    {"make": make, "check": check}[sys.argv[1]]()


main()
