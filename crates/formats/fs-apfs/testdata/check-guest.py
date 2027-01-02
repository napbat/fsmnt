"""Runs in the guest of `check-with-linux.sh`."""

import fcntl
import hashlib
import os
import subprocess
import sys
from pathlib import Path

OUT = Path("/out")
WORK = Path("/tmp/work")
MOUNT = Path("/tmp/volume")
FICLONE = 0x40049409
# An identifier of a container and one of its volume, so that each run gives the same bytes.
UUIDS = ("-U", "11111111-2222-3333-4444-555555555555", "-u", "66666666-7777-8888-9999-aaaaaaaaaaaa")


def run(*command: object) -> None:
    """Run a command, and stop if it fails."""
    subprocess.run([str(word) for word in command], check=True)


def mount(image: Path) -> None:
    """Mount a container for changes."""
    run("mount", "-t", "apfs", "-o", "loop,readwrite", image, MOUNT)


def lines(seed: str, count: int) -> bytes:
    """Return text that differs in each line, and that compresses well."""
    return b"".join(f"{seed} {number:07}\n".encode() for number in range(count))


def fill(root: Path) -> None:
    """Make files of each kind. The tests change those below `adopt`."""
    (root / "text").write_bytes(lines("text", 5000))
    os.link(root / "text", root / "hard link")
    os.symlink("text", root / "link")
    os.mkfifo(root / "pipe")
    names = root / "names"
    names.mkdir()
    for number in range(300):
        (names / f"Entry {number} {'n' * (number % 50)}").write_bytes(b"x" * (number % 5))
    os.setxattr(root / "text", "osx.a large value", lines("value", 2000))

    adopt = root / "adopt"
    (adopt / "below").mkdir(parents=True)
    (adopt / "one").write_bytes(lines("one", 3000))
    with (adopt / "one").open("rb") as source, (adopt / "clone").open("wb") as target:
        fcntl.ioctl(target, FICLONE, source.fileno())
    with (adopt / "holes").open("wb") as file:
        for number in range(6):
            file.seek(number * 50_000)
            file.write(lines(f"part {number}", 300))
    (adopt / "below" / "two").write_bytes(lines("two", 1000))


def make(name: str, *options: str, snapshot: bool) -> None:
    """Make a container, and compress it."""
    image = WORK / f"{name}.img"
    with image.open("wb") as file:
        file.truncate(8 << 20)
    run("mkapfs", *UUIDS, *options, image)
    mount(image)
    fill(MOUNT)
    if snapshot:
        run("apfs-snap", MOUNT, "the snapshot")
        (MOUNT / "adopt" / "after").write_bytes(lines("after", 500))
        (MOUNT / "adopt" / "one").write_bytes(lines("newer", 200))
        (MOUNT / "text").unlink()
    run("umount", MOUNT)
    run("apfsck", "-cuw", image)
    run("zstd", "--ultra", "-22", "--long=27", "-q", "-f", image, "-o", OUT / f"{name}.img.zst")


def make_empty(name: str, size: int, *options: str) -> None:
    """Make a container without files, and compress it."""
    image = WORK / f"{name}.img"
    with image.open("wb") as file:
        file.truncate(size << 20)
    run("mkapfs", *UUIDS, *options, image)
    run("zstd", "--ultra", "-22", "--long=27", "-q", "-f", image, "-o", OUT / f"{name}.img.zst")
    image.unlink()


def listing() -> set[str]:
    """Return a line for each object, as the test makes them."""
    found = set()
    for path in MOUNT.rglob("*"):
        if path.is_symlink():
            content = hashlib.sha256(str(path.readlink()).encode()).hexdigest()
        elif path.is_dir():
            content = "directory"
        elif path.is_file():
            content = hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            content = "other"
        found.add(f"{content} /{path.relative_to(MOUNT)}")
    return found


def fsck(image: Path, *options: str) -> bool:
    """Return whether `apfsck` finds nothing."""
    command = ["apfsck", *options, str(image)]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    text = (result.stdout + result.stderr).strip()
    if text or result.returncode:
        print(image.name, result.returncode, text)
    return not text and result.returncode == 0


def check(source: Path) -> bool:
    """Check one container, then change it with the module and check it again."""
    image = WORK / source.name
    image.write_bytes(source.read_bytes())
    # The containers between two checkpoints are not closed, so not with `-c`.
    good = fsck(image, "-uw")
    mount(image)
    found = listing()
    expected = set(source.with_suffix(".txt").read_text(encoding="utf-8").splitlines())
    for line in found ^ expected:
        print("  ", source.name, "+" if line in found else "-", line)
    try:
        files = [path for path in MOUNT.rglob("*") if not path.is_symlink() and path.is_file()]
        for path in files[::3]:
            path.unlink()
        for number in range(20):
            (MOUNT / f"linux {number}").write_bytes(lines("linux", 50 * number))
    except OSError as error:
        # Some of the containers are full.
        print("  ", source.name, error)
    run("umount", MOUNT)
    good &= found == expected and fsck(image, "-cuw")
    image.unlink()
    print(source.name, "good" if good else "BAD", flush=True)
    return good


def main() -> None:
    """Make or check containers."""
    WORK.mkdir()
    MOUNT.mkdir()
    subprocess.run(["dmesg", "--console-level", "1"], check=True)
    run("modprobe", "--all", "loop", "libcrc32c")
    run("insmod", "/apfsrw/apfs.ko")
    if sys.argv[1] == "--make-images":
        make_empty("empty-small", 1)
        make_empty("empty-sensitive", 2, "-s")
        make_empty("empty-medium", 16, "-s")
        make_empty("empty-large", 300)
        make("filled-sensitive", "-s", snapshot=False)
        make("filled-insensitive", snapshot=False)
        make("filled-snapshot", snapshot=True)
        return
    images = sorted(OUT.glob("*.img"))
    bad = [image.name for image in images if not check(image)]
    log = subprocess.run(["dmesg"], capture_output=True, text=True, check=True).stdout
    print("\n".join(line for line in log.splitlines() if "APFS" in line and "rror" in line))
    print(len(images), "containers, not good:", bad)
    if bad or not images:
        sys.exit(1)


main()
